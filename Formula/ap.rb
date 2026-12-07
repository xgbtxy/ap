class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.108.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.108.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "d8ac69c308fcea5675db604df70adec86d00280daf0f58f1e0b8fa7bb961ef07"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.108.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "737ad4f64596c55586ac6ffb9ee6563a15a1ca3e010432ab09828d52103ae229"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.108.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b05cb092b3e5c735c0f19fa0ceeb4a967c51bf9b15e567f3789e1014f3c6489f"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.108.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "712aef2df5e4d19a704f5ca098d2aa8851d6c377d828886461d009edc68a9a85"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
