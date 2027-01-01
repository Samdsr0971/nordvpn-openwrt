# NordVPN for OpenWrt — by Samdsr0971

NordVPN engine for OpenWrt / Kwrt on NanoPi R2S (aarch64, musl).

Official nordvpn-linux client is Go but tied to systemd/NetworkManager/dbus
and native libtelio/libdrop; this is a clean OpenWrt engine using the same
official NordVPN API endpoints as that client.

## Features
- Token login (my.nordaccount.com -> NordVPN -> Access token)
- Country / server selection (lowest load recommendation)
- NordLynx (WireGuard) and OpenVPN UDP
- LAN routing + NAT masquerade, endpoint host route, clean disconnect
- LuCI panel: Services -> NordVPN

## Install
```
opkg install nordvpn_1.0.0-1_aarch64_cortex-a53.ipk luci-app-nordvpn_1.0.0-1_all.ipk
nordctl login <token>
nordctl connect DE nordlynx
nordctl status
nordctl disconnect
```
OpenVPN needs: `opkg install openvpn-openssl`

Not yet tested on board hardware. Credit: Samdsr0971. GPL-3.0.
