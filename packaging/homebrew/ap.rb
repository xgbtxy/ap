class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.111.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.111.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "8f2356a788046c66753fdb7ac48e2a2fbe51198a20670a106e534d94be9b9ccc"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.111.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "74a994896b0a816d8be55e2ce2518246252514713a4111f2b4a3e2adc46cd322"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.111.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b832e13dcc5fdddf49cfc237b96b849af18a82b1d953b9a4b99c58b00f26dd60"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.111.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3624b86daa56f57575aa7dd6bb071c16b907ab5328cfeed588036324db6ad39f"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
