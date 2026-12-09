class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.115.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.115.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "cdad08361cf9abe43427cb5308a43f8308e8112ca7f33eb15d46d1d490764a5f"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.115.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "0d17dc774d84aec995cde01c2c1a86f19cafcc8e96fe28405b2cdc5e3c0dd8a3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.115.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4f2f99fedf3e05121db649aadd3307e06ce0aa48adf77ccf9719bacf1ccd8bea"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.115.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "2ce7131da4e4618cc2bc93ad9f6d73d3c3a78a705ad9c93e2fedba42c5e4cde1"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
