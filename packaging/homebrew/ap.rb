class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.101.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.101.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "69b4d3f2e8902077cabf56ef15cfd73339d2bd8104d3690fc7e34129d24b2e21"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.101.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "583d3b781559a713136a2463a1273e893193bd14bae82f51670b07bd07a8d7f3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.101.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a2e7995154fe84245e3703848c1bb22c74733e8126ad242fdd8f9485d246d2b9"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.101.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "e4e720850b0c7002b83b050abceb8dc28ee161198d482ea1222e0ee59bcf887f"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
