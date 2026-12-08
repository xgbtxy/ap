class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.114.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.114.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "64edcfc3832c766199be3585dbb5d96ac0a977c1f971a07c4aec94893523dcf2"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.114.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "3c0b9bcdaf098994996dbc7b140879cf0568a0c8e0e58f1f4e88ce6da4d7d670"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.114.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "e033326ea7650940d24345cf87bad5e95bb2aee24eb23c8c4d3918219817c757"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.114.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "acbd7c57ccc4ae3433f6674ebce028cdd9dfdf0a0411a04a6aeccbb2223d5d14"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
