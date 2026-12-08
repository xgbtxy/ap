class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.113.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.113.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "a2ae216b277e59fa8dccc496044a72b60b89e88723bb17d8700da28a82c96f77"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.113.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "95059a493dca8fa947d3724c61ce17da13a97dd67cb840b5c6b5817fc4e5c0e1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.113.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2cd74f6f9b7cd9a623571cabec16ab9de336e776b82c116f9181d13a5f805922"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.113.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "e1a37bbcfb4a0ae086d6f7f96fbe97a9f4f0b905d50e2252754535114aa8b00d"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
