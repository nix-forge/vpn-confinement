# Values shared by the VM tests. The WireGuard keys are public test vectors:
# never use them outside these tests. Addresses come from documentation and
# unique-local ranges.
{
  keys = {
    a = {
      private = "IIQQoAYx9OVGn+Fa4lKPUaCbrp7I4qWU+NKSwEJmVEg=";
      public = "BGQZc7nARhXGhVLfyvqlf1mtQLYTf1sgKorvkTHbNXY=";
    };
    b = {
      private = "8OyHrUloVmAy7kUyEADiRsyWkdk/DOgSi+tdxbu1gFI=";
      public = "CjB2dpW36j8I93d9FgyzIliDaayU9/RrSsxhYnKwpxU=";
    };
    server = {
      private = "2J2fBgmlaUDX1vztQR7HLN3GHs0+7QP0YUtRDssJxG0=";
      public = "WO7levvmnB6ZLicip/sVnImLAnEi+iRPzyXr/o3i4jc=";
    };
  };

  # Addresses inside the tunnel.
  tunnel = {
    server4 = "10.100.0.1";
    server6 = "fd00:100::1";
    a4 = "10.100.0.2";
    a6 = "fd00:100::2";
    b4 = "10.100.0.3";
    b6 = "fd00:100::3";
  };

  wireguardPort = 51820;
}
