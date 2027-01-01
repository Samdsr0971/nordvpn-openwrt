// nordctl - NordVPN engine for OpenWrt (NanoPi R2S / Kwrt)
// Uses NordVPN official API (same endpoints as nordvpn-linux client):
//   GET /v1/servers/countries, /v1/servers/recommendations
//   GET /v1/users/services/credentials  (basic auth: token:<access-token>)
// NordLynx = WireGuard, OpenVPN via openvpn client if installed.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const api = "https://api.nordvpn.com/v1"
const confDir = "/etc/nordvpn"

type Country struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Code string `json:"code"`
}
type Tech struct {
	Identifier string `json:"identifier"`
	Metadata   []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"metadata"`
	Pivot struct {
		Status string `json:"status"`
	} `json:"pivot"`
}
type Server struct {
	Name         string `json:"name"`
	Station      string `json:"station"`
	Hostname     string `json:"hostname"`
	Load         int    `json:"load"`
	Technologies []Tech `json:"technologies"`
	Locations    []struct {
		Country struct {
			Name string `json:"name"`
			Code string `json:"code"`
		} `json:"country"`
	} `json:"locations"`
}
type Creds struct {
	Username         string `json:"username"`
	Password         string `json:"password"`
	NordlynxKey      string `json:"nordlynx_private_key"`
}

func get(url, token string, out any) error {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "NordVPN Linux 3.20.0")
	if token != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("token:"+token)))
	}
	c := &http.Client{Timeout: 30 * time.Second}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 {
		return fmt.Errorf("api %d: %s", r.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.Unmarshal(b, out)
}
func readToken() string {
	b, _ := os.ReadFile(filepath.Join(confDir, "token"))
	return strings.TrimSpace(string(b))
}
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
func out(name string, args ...string) string {
	b, _ := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(b))
}

func wgPubkey(s Server) string {
	for _, t := range s.Technologies {
		if t.Identifier == "wireguard_udp" && t.Pivot.Status == "online" {
			for _, m := range t.Metadata {
				if m.Name == "public_key" {
					return m.Value
				}
			}
		}
	}
	return ""
}
func hasTech(s Server, id string) bool {
	for _, t := range s.Technologies {
		if t.Identifier == id && t.Pivot.Status == "online" {
			return true
		}
	}
	return false
}

func recommend(country string, proto string) (Server, error) {
	var countries []Country
	if err := get(api+"/servers/countries", "", &countries); err != nil {
		return Server{}, err
	}
	id := 0
	for _, c := range countries {
		if strings.EqualFold(c.Code, country) || strings.EqualFold(c.Name, country) {
			id = c.ID
		}
	}
	url := api + "/servers/recommendations?limit=30"
	if id > 0 {
		url += fmt.Sprintf("&filters[country_id]=%d", id)
	}
	var servers []Server
	if err := get(url, "", &servers); err != nil {
		return Server{}, err
	}
	tech := "wireguard_udp"
	if proto == "openvpn" {
		tech = "openvpn_udp"
	}
	sort.Slice(servers, func(i, j int) bool { return servers[i].Load < servers[j].Load })
	for _, s := range servers {
		if hasTech(s, tech) && (proto != "nordlynx" || wgPubkey(s) != "") {
			return s, nil
		}
	}
	return Server{}, fmt.Errorf("no server for %s/%s", country, proto)
}

func connect(country, proto string) error {
	token := readToken()
	if token == "" {
		return fmt.Errorf("not logged in: nordctl login <token> (token from my.nordaccount.com)")
	}
	var creds Creds
	if err := get(api+"/users/services/credentials", token, &creds); err != nil {
		return fmt.Errorf("credentials: %w", err)
	}
	s, err := recommend(country, proto)
	if err != nil {
		return err
	}
	fmt.Printf("server: %s (%s) load %d%% proto %s\n", s.Name, s.Hostname, s.Load, proto)
	disconnect()
	if proto == "openvpn" {
		return connectOpenVPN(s, creds)
	}
	return connectWG(s, creds)
}

func connectWG(s Server, creds Creds) error {
	if creds.NordlynxKey == "" {
		return fmt.Errorf("no nordlynx key in credentials")
	}
	os.MkdirAll(confDir, 0700)
	keyFile := filepath.Join(confDir, "wg.key")
	os.WriteFile(keyFile, []byte(creds.NordlynxKey+"\n"), 0600)
	// endpoint route via current default gateway, then default via wg
	gw := ""
	for _, l := range strings.Split(out("ip", "route", "show", "default"), "\n") {
		f := strings.Fields(l)
		for i, w := range f {
			if w == "via" && i+1 < len(f) {
				gw = f[i+1]
			}
		}
	}
	run("ip", "link", "add", "dev", "nord0", "type", "wireguard")
	run("ip", "address", "add", "10.5.0.2/32", "dev", "nord0")
	if err := run("wg", "set", "nord0", "private-key", keyFile, "peer", wgPubkey(s),
		"endpoint", s.Station+":51820", "allowed-ips", "0.0.0.0/0", "persistent-keepalive", "25"); err != nil {
		return err
	}
	run("ip", "link", "set", "nord0", "up")
	if gw != "" {
		run("ip", "route", "add", s.Station+"/32", "via", gw)
	}
	run("ip", "route", "add", "0.0.0.0/1", "dev", "nord0")
	run("ip", "route", "add", "128.0.0.0/1", "dev", "nord0")
	// NAT for LAN clients
	run("nft", "add", "table", "ip", "nordvpn")
	run("nft", "add", "chain", "ip", "nordvpn", "post", "{ type nat hook postrouting priority 100 ; }")
	run("nft", "add", "rule", "ip", "nordvpn", "post", "oifname", "nord0", "masquerade")
	os.WriteFile(filepath.Join(confDir, "state"), []byte("nordlynx "+s.Hostname+" "+s.Station+"\n"), 0644)
	fmt.Println("connected nordlynx via nord0")
	return nil
}

func connectOpenVPN(s Server, creds Creds) error {
	if _, err := exec.LookPath("openvpn"); err != nil {
		return fmt.Errorf("openvpn not installed (opkg install openvpn-openssl)")
	}
	os.MkdirAll(confDir, 0700)
	auth := filepath.Join(confDir, "auth.txt")
	os.WriteFile(auth, []byte(creds.Username+"\n"+creds.Password+"\n"), 0600)
	// fetch official ovpn profile
	resp, err := http.Get("https://downloads.nordcdn.com/configs/files/ovpn_udp/servers/" + s.Hostname + ".udp.ovpn")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("ovpn profile %d", resp.StatusCode)
	}
	prof := filepath.Join(confDir, "nord.ovpn")
	os.WriteFile(prof, b, 0600)
	cmd := exec.Command("openvpn", "--config", prof, "--auth-user-pass", auth,
		"--daemon", "--log", "/tmp/nordvpn.log", "--writepid", "/tmp/nordvpn.pid",
		"--dev", "nord0", "--route-nopull", "--redirect-gateway", "def1")
	if err := cmd.Run(); err != nil {
		return err
	}
	run("nft", "add", "table", "ip", "nordvpn")
	run("nft", "add", "chain", "ip", "nordvpn", "post", "{ type nat hook postrouting priority 100 ; }")
	run("nft", "add", "rule", "ip", "nordvpn", "post", "oifname", "nord0", "masquerade")
	os.WriteFile(filepath.Join(confDir, "state"), []byte("openvpn "+s.Hostname+" "+s.Station+"\n"), 0644)
	fmt.Println("openvpn started, log /tmp/nordvpn.log")
	return nil
}

func disconnect() {
	if b, err := os.ReadFile("/tmp/nordvpn.pid"); err == nil {
		run("kill", strings.TrimSpace(string(b)))
		os.Remove("/tmp/nordvpn.pid")
	}
	run("ip", "route", "del", "0.0.0.0/1", "dev", "nord0")
	run("ip", "route", "del", "128.0.0.0/1", "dev", "nord0")
	if b, err := os.ReadFile(filepath.Join(confDir, "state")); err == nil {
		f := strings.Fields(string(b))
		if len(f) == 3 {
			run("ip", "route", "del", f[2]+"/32")
		}
	}
	run("ip", "link", "del", "nord0")
	run("nft", "delete", "table", "ip", "nordvpn")
	os.Remove(filepath.Join(confDir, "state"))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: nordctl login <token>|logout|countries|servers [CC]|connect [CC] [nordlynx|openvpn]|disconnect|status")
		return
	}
	var err error
	switch os.Args[1] {
	case "login":
		if len(os.Args) < 3 {
			err = fmt.Errorf("token required")
			break
		}
		var creds Creds
		if err = get(api+"/users/services/credentials", os.Args[2], &creds); err == nil {
			os.MkdirAll(confDir, 0700)
			os.WriteFile(filepath.Join(confDir, "token"), []byte(os.Args[2]+"\n"), 0600)
			fmt.Println("logged in, user:", creds.Username)
		}
	case "logout":
		disconnect()
		os.Remove(filepath.Join(confDir, "token"))
		fmt.Println("logged out")
	case "countries":
		var cs []Country
		if err = get(api+"/servers/countries", "", &cs); err == nil {
			for _, c := range cs {
				fmt.Printf("%s %s\n", c.Code, c.Name)
			}
		}
	case "servers":
		cc := ""
		if len(os.Args) > 2 {
			cc = os.Args[2]
		}
		var s Server
		if s, err = recommend(cc, "nordlynx"); err == nil {
			fmt.Printf("%s %s %s load %d%%\n", s.Name, s.Hostname, s.Station, s.Load)
		}
	case "connect":
		cc, proto := "", "nordlynx"
		if len(os.Args) > 2 {
			cc = os.Args[2]
		}
		if len(os.Args) > 3 {
			proto = os.Args[3]
		}
		err = connect(cc, proto)
	case "disconnect":
		disconnect()
		fmt.Println("disconnected")
	case "status":
		b, e := os.ReadFile(filepath.Join(confDir, "state"))
		if e != nil {
			fmt.Println("disconnected")
		} else {
			fmt.Print("connected: ", string(b))
			fmt.Println(out("wg", "show", "nord0", "latest-handshakes"))
		}
	default:
		err = fmt.Errorf("unknown command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
