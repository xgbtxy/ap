class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.99.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.99.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "a86a072f58c8e058c1487955ca28b52e29153c48d92c6d1983c4c609f54fca6a"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.99.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "38734beeb77358d38eb4e8d6b7b8a7cc22ec54b2081bd39479a46070132d6fc7"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.99.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "8c8dd491aa45681c367c2f7b6079fae679708dd8e9e0e8c6d066fc6d2e3b7894"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.99.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "1338d4a5592e25757604d5132d29ac280f78396641b28a7e0ca941d8d9421954"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
