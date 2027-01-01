include $(TOPDIR)/rules.mk
PKG_NAME:=nordvpn
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0
include $(INCLUDE_DIR)/package.mk
define Package/nordvpn
  SECTION:=net
  CATEGORY:=Network
  TITLE:=NordVPN engine for OpenWrt (NordLynx/OpenVPN)
  DEPENDS:=+wireguard-tools +kmod-wireguard +ip-full +ca-bundle
  URL:=https://github.com/Samdsr0971/nordvpn-openwrt
endef
define Package/nordvpn/description
 NordVPN client engine for OpenWrt: token login, server selection,
 NordLynx (WireGuard) and OpenVPN, LAN NAT routing. LuCI panel separate.
endef
define Build/Compile
	cd $(PKG_BUILD_DIR) && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o nordctl ./cmd/nordctl
endef
define Package/nordvpn/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nordctl $(1)/usr/bin/nordctl
endef
$(eval $(call BuildPackage,nordvpn))
