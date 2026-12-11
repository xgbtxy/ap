class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.117.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.117.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "7abcef9895beed2ba4f97c3144458bca14f99ef484bbcf8ded1cf271fd3ecece"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.117.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "2120897549c8d3de779a56c927ced4a60a76888b13d3d1673cc9dda447f06268"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.117.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4054310dff6a1dc592533712891f10b38cc773335fb73918af0e6173af6b0f68"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.117.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "ab0e001cb74f2a3d0311e6f97c422d64810f93b8ab7bb5b97ae4bf8f019a7f5f"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
