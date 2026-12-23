# portForwarding: the port that a VPN provider assigns over NAT-PMP.
#
# An unprivileged program in the namespace renews the lease and keeps the port in
# a set of the namespace firewall. Services with vpn.forwardedPortVariable read
# the port from an environment file, and restart when it changes.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib) getExe getExe' nameValuePair;
  cfg = config.services.vpnConfinement;
  names = import ./names.nix { inherit lib; };
  sandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  namespaces = lib.filterAttrs (_: ns: ns.enable && ns.portForwarding.enable) cfg.namespaces;

  tool = getExe (pkgs.callPackage ../../packages/port-forwarding/package.nix { });
  nft = getExe pkgs.nftables;

  # The services that get the port.
  consumers =
    name:
    lib.filterAttrs (
      _: service:
      service.vpn.enable && service.vpn.namespace == name && service.vpn.forwardedPortVariable != null
    ) config.systemd.services;

  settings =
    name: ns:
    pkgs.writers.writeJSON "vpn-confinement-${name}-port-forwarding.json" {
      inherit (ns.portForwarding) gateway;
      inherit nft;
      table = names.namespaceTable;
      set = names.forwardedPortsSet;
      reservedPorts = lib.unique (
        ns.publishToHost.tcp
        ++ ns.publishToHost.udp
        ++ map (entry: entry.port) (ns.publishToLocalhost.tcp ++ ns.publishToLan.tcp)
        ++ ns.connectToHost.tcp
        ++ map (entry: entry.localPort) ns.connectToLan.tcp
      );
      variables = lib.unique (
        lib.mapAttrsToList (_: service: service.vpn.forwardedPortVariable) (consumers name)
      );
      outputs = names.portForwardingOutputs name;
    };

  forwardingService =
    name: ns:
    let
      wireguard = "${names.wireguardUnit ns}.service";
    in
    {
      description = "Keep the forwarded port of VPN confinement namespace ${name}";
      # The namespace as well, so that its reload is over before the one here.
      after = [
        "${names.netnsUnit name}.service"
        wireguard
      ]
      ++ names.tunnelReady config.systemd.targets ns;
      bindsTo = [ wireguard ];
      # Started with the tunnel, and by the target when a rebuild adds it to a
      # running one.
      wantedBy = [
        wireguard
        "multi-user.target"
      ];
      # A new firewall policy starts with an empty set.
      unitConfig.ReloadPropagatedFrom = "${names.netnsUnit name}.service";
      # A restart keeps the lease and the running services.
      stopIfChanged = false;
      serviceConfig = sandbox.ipcMasks false // {
        # Ready once there is a port, or none came for a while.
        Type = "notify";
        ExecStart = "${tool} ${settings name ns}";
        ExecReload = "-${nft} -f ${(names.portForwardingOutputs name).rules}";
        Restart = "always";
        RestartSec = 5;
        NetworkNamespacePath = names.netnsPath name;
        RuntimeDirectory = names.portForwardingRuntimeDirectory name;
        # Remembers which port the running services have.
        RuntimeDirectoryPreserve = true;
        DynamicUser = true;
        User = names.portForwardingUser name;
        # For nft, and only in this network namespace.
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        AmbientCapabilities = "CAP_NET_ADMIN";
        PrivateDevices = true;
        PrivateIPC = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_NETLINK"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };

  # The forwarding unit cannot restart services itself. It writes a file, and
  # systemd does the rest. PathChanged would miss a file that is written before
  # this unit starts, as when the port changed while the forwarding unit was
  # down. So the file stays until its message has been read.
  changedPath = name: {
    description = "Watch the forwarded port of VPN confinement namespace ${name}";
    after = [ "${names.portForwardingUnit name}.service" ];
    bindsTo = [ "${names.portForwardingUnit name}.service" ];
    wantedBy = [ "${names.portForwardingUnit name}.service" ];
    # By default a path unit starts before every service, also the one above.
    unitConfig.DefaultDependencies = false;
    before = [ "shutdown.target" ];
    conflicts = [ "shutdown.target" ];
    pathConfig.PathExists = (names.portForwardingOutputs name).changed;
  };
  changedService = name: {
    description = "Restart the services that use the forwarded port of VPN confinement namespace ${name}";
    serviceConfig = {
      Type = "oneshot";
      ExecStartPre = "${getExe' pkgs.coreutils "rm"} -f ${(names.portForwardingOutputs name).changed}";
      ExecStart = lib.concatStringsSep " " (
        [
          (getExe' config.systemd.package "systemctl")
          "--no-block"
          "try-restart"
        ]
        ++ map (service: "${service}.service") (lib.attrNames (consumers name))
      );
    };
  };

  # Without services that get the port there is nothing to restart.
  notified = lib.filterAttrs (name: _: consumers name != { }) namespaces;
in
{
  config = lib.mkIf cfg.enable {
    systemd.services = lib.mkMerge [
      (lib.mapAttrs' (
        name: ns: nameValuePair (names.portForwardingUnit name) (forwardingService name ns)
      ) namespaces)
      (lib.mapAttrs' (
        name: _: nameValuePair (names.portChangedUnit name) (changedService name)
      ) namespaces)
    ];
    systemd.paths = lib.mapAttrs' (
      name: _: nameValuePair (names.portChangedUnit name) (changedPath name)
    ) notified;
  };
}
