# Single TCP ports forwarded between the host and a namespace by
# systemd-socket-proxyd: a socket listens on one side, and its service
# connects to 127.0.0.1 on the other. No packet is routed between the two, so
# the host needs no IP forwarding and the namespace firewall no exception.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnConfinement;
  names = import ./names.nix { inherit lib; };
  sandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  ipv6 = config.networking.enableIPv6;

  perNamespace = f: lib.concatLists (lib.mapAttrsToList f namespaces);
  proxies =
    # connectToHost: confined services reach a host port at their own 127.0.0.1.
    perNamespace (
      name: ns:
      map (port: {
        inherit name ns port;
        unit = names.proxyUnit "connect-host" name port;
        description = "host TCP port ${toString port} for VPN confinement namespace ${name}";
        socket = {
          ListenStream = "127.0.0.1:${toString port}";
          NetworkNamespacePath = names.netnsPath name;
        };
        service = { };
      }) (lib.unique ns.connectToHost.tcp)
    )
    # publishToLocalhost and publishToLan: the other direction.
    ++ perNamespace (
      name: ns:
      let
        publish =
          to: socket: entry:
          let
            hostPort = toString entry.hostPort;
          in
          {
            inherit name ns;
            inherit (entry) port;
            unit = names.proxyUnit "publish-${to}" name entry.hostPort;
            description = "TCP port ${toString entry.port} of VPN confinement namespace ${name} on ${to} port ${hostPort}";
            socket = socket hostPort // {
              BindIPv6Only = "ipv6-only";
            };
            service.NetworkNamespacePath = names.netnsPath name;
          };
      in
      map (publish "localhost" (port: {
        ListenStream = [ "127.0.0.1:${port}" ] ++ lib.optional ipv6 "[::1]:${port}";
      })) (lib.unique ns.publishToLocalhost.tcp)
      ++ map (publish "lan" (port: {
        ListenStream = [ "0.0.0.0:${port}" ] ++ lib.optional ipv6 "[::]:${port}";
        # Checked for every packet, before the proxy sees a connection.
        IPAddressAllow = [ "localhost" ] ++ ns.publishToLan.allowedCidrs;
        IPAddressDeny = "any";
      })) (lib.unique ns.publishToLan.tcp)
    );

  units = make: lib.genAttrs' proxies (proxy: lib.nameValuePair proxy.unit (make proxy));

  socketUnit = proxy: {
    description = "Listen for ${proxy.description}";
    # Lives and dies with the namespace, and listens before the tunnel and so
    # before confined services.
    after = [ "${names.netnsUnit proxy.name}.service" ];
    bindsTo = [ "${names.netnsUnit proxy.name}.service" ];
    # Started with the tunnel, and by the target when a rebuild adds a port
    # to a running one.
    wantedBy = [
      "${names.wireguardUnit proxy.ns}.service"
      "multi-user.target"
    ];
    before = [
      "${names.wireguardUnit proxy.ns}.service"
      "shutdown.target"
    ];
    conflicts = [ "shutdown.target" ];
    unitConfig.DefaultDependencies = false;
    socketConfig = proxy.socket;
  };

  serviceUnit = proxy: {
    description = "Forward ${proxy.description}";
    # A new namespace needs a new listener; stop with the old one.
    bindsTo = [ "${proxy.unit}.socket" ];
    after = [ "${proxy.unit}.socket" ];
    # DynamicUser implies NoNewPrivileges and a read-only file system. Each
    # proxy has its own user, and the confined services' private /run and
    # host IPC masks.
    serviceConfig =
      sandbox.ipcMasks false
      // {
        ExecStart = "${config.systemd.package}/lib/systemd/systemd-socket-proxyd 127.0.0.1:${toString proxy.port}";
        DynamicUser = true;
        User = names.proxyUser proxy.unit;
        CapabilityBoundingSet = "";
        PrivateDevices = true;
        PrivateIPC = true;
        ProtectProc = "invisible";
        ProtectHostname = true;
        RestrictNamespaces = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        # The proxy itself connects to loopback only. Connections that the
        # socket accepted keep the socket's own filter.
        IPAddressAllow = "localhost";
        IPAddressDeny = "any";
        SystemCallFilter = [ "@system-service" ];
      }
      // proxy.service;
  };
in
{
  config = lib.mkIf cfg.enable {
    systemd.sockets = units socketUnit;
    systemd.services = units serviceUnit;
    networking.firewall.allowedTCPPorts = perNamespace (
      _: ns: map (entry: entry.hostPort) ns.publishToLan.tcp
    );
  };
}
