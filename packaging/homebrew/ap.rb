class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.98.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.98.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "7e77b57ac3f0a256ef7d728d113c1c2737ac24701a58579ea606de12f758b88c"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.98.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "0395d498ffc87afd9156bfa4a50450ed1098ebc2db67b9d0bbb718ae731d9e12"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.98.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d8f8b974fc76ed9164f4740a3009cf23431a873f211b58aee1a3ab30506d18bb"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.98.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "da08f37a5db8d2e729a819f95df3a888492e9a2f966226507e29cc7ae4e445c7"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
