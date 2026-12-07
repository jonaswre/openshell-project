# Build environment for osbx-gui (gpui needs these system libraries on Linux).
#   nix-shell gui/shell.nix --run 'cargo build --release --manifest-path gui/Cargo.toml'
{ pkgs ? import <nixpkgs> { } }:
let
  libs = with pkgs; [
    fontconfig
    freetype
    libxkbcommon
    wayland
    vulkan-loader
    xorg.libX11
    xorg.libxcb
    xorg.libXcursor
    xorg.libXi
    xorg.libXrandr
    alsa-lib
    openssl
  ];
in
pkgs.mkShell {
  nativeBuildInputs = with pkgs; [ pkg-config cmake perl clang ];
  buildInputs = libs;
  # gpui loads Vulkan, Wayland and X11 libraries at run time.
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath libs;
  LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
}
