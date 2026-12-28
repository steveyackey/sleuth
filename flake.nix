{
  description = "sleuth: a fast, read-only disk-space detective for macOS and Linux";

  inputs = {
    blood-nix.url = "github:steveyackey/blood-nix";
    nixpkgs.follows = "blood-nix/nixpkgs";
  };

  outputs =
    {
      self,
      blood-nix,
      nixpkgs,
    }:
    let
      inherit (nixpkgs) lib;
      # No x86_64-darwin: Nix and nixpkgs have dropped it. Intel Macs use the release binary.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAll =
        f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system} blood-nix.lib.${system});

      # package.blood holds the version; the release PR changes it.
      version = builtins.head (
        builtins.match ".*version: \"([^\"]+)\".*" (
          builtins.replaceStrings [ "\n" ] [ " " ] (builtins.readFile ./package.blood)
        )
      );
      source = {
        pname = "sleuth";
        inherit version;
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./package.blood
            ./src
          ];
        };
      };
      package = source // {
        entry = "sleuth.main";
        # Blood builds for recent CPUs (AVX2, Armv8.2) unless told otherwise. That gains nothing here.
        extraEnv.BLOOD_CPU = "generic";
        meta = {
          description = "Read-only disk-space detective for macOS and Linux";
          homepage = "https://github.com/steveyackey/sleuth";
          license = lib.licenses.mit;
          platforms = systems;
        };
      };
    in
    {
      packages = forAll (
        pkgs: blood:
        let
          cpu = pkgs.stdenv.hostPlatform.parsed.cpu.name;
          sleuth = blood.mkBloodPackage package;
          # What releases ship, which has to run without Nix.
          portable =
            target: args:
            blood.mkBloodPackage (
              package
              // {
                inherit target;
                doCheck = false;
              }
              // args
            );
          muslSysroot = pkgs.runCommand "musl-sysroot" { } ''
            mkdir -p $out/usr/lib/${cpu}-linux-musl
            ln -s ${lib.getLib pkgs.musl}/lib/* $out/usr/lib/${cpu}-linux-musl/
          '';
          # blood-nix's own driver links everything with glibc's start files and loader.
          muslClang =
            let
              inherit (blood-nix.packages.${pkgs.stdenv.hostPlatform.system}.blood.passthru) cc;
            in
            pkgs.writeShellScriptBin "clang" ''
              exec ${cc}/libexec/clang -resource-dir ${cc}/lib/clang/* -B${cc}/gcc -L${cc}/gcc \
                --ld-path=${cc}/libexec/ld.lld -Wno-unused-command-line-argument "$@"
            '';
        in
        {
          inherit sleuth;
          default = sleuth;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # Static, so it runs on any distro.
          "sleuth-${cpu}-unknown-linux-musl" = portable "${cpu}-unknown-linux-musl" {
            clang = muslClang;
            extraEnv = package.extraEnv // {
              BLOOD_MUSL_SYSROOT = "${muslSysroot}";
            };
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          sleuth-aarch64-apple-darwin = sleuth;
          sleuth-x86_64-apple-darwin = portable "x86_64-apple-darwin" { };
        }
      );

      apps = forAll (
        pkgs: _: rec {
          sleuth = {
            type = "app";
            program = lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.sleuth;
            meta.description = "Find what's eating your disk (read-only)";
          };
          default = sleuth;
        }
      );

      overlays.default = final: _prev: {
        sleuth = self.packages.${final.stdenv.hostPlatform.system}.sleuth;
      };

      checks = forAll (_: blood: { default = blood.mkBloodTest source; });

      devShells = forAll (
        _: blood: {
          default = blood.mkShell {
            # Links the Blood agent skill of this compiler version into .claude/skills and .agents/skills.
            installSkill = true;
            # Conventional Commits check on every commit (see commitlint.config.mjs).
            shellHook = ''
              git config core.hooksPath .githooks 2>/dev/null || true
            '';
          };
        }
      );

      formatter = forAll (pkgs: _: pkgs.nixfmt);
    };
}
