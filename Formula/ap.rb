class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.109.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.109.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "636fdacc2f01c69a1d3132ac1102f71c897152123316f0a788419367a60cbc28"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.109.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "73496cb2a981d0257b40f3e1835fd1c255a6f6822f351ba8bd74a3bef75776b5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.109.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a515db55b49e72442d7122a5622862ab5517fa968264466612d5dcdbcbfa8516"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.109.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "0f67b31f9c890ca4013b415e1ec29717108052eb27f46a5ed0be8e20cc3b4b0d"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
