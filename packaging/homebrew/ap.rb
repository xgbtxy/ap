class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.105.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.105.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "c338f652311cca4e788b1fe63e76571fdcc22a140856f8c9b9544d8917a3620c"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.105.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "ffeb9f75f8b78853cc9cec6bbb4819f9e7ff4b0c0cdc23c7e68d025adf489b21"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.105.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "5d12498c2b76ac1f81b26ba747997b9db9efd4b463d4b0ef175f801b6ab3fc1a"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.105.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "5c329b05db6cafc9f4ca2272b9be414fa7943555f05f64d9335724967023ca63"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
