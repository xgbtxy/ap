class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.116.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.116.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "636c578899b7e3d63375413bf26b2e525a49827c60b69a184d36fcc80d3afa8c"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.116.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "19f36ca8c5ce901e1c2cfe0b9850ee40739e2cc6625c6710e8928aa26fbb957a"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.116.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0cbe36a1cb89ef452925f792f60c530f1db07da546c949c0152f6495f67d5a52"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.116.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "6db4d8276d7a96b41425c99990b4ae9fe7e3f391134823ddcef8aac294a8876d"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
