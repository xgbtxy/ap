class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.103.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.103.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "cbc0436dd4919abc0d140778d33ab1331d25c5616c113a33c8be711dd5a494f1"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.103.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "ab3744333ddd595b1ceb96e2459c47e3812ccc8c686b7f66d3069b3690720d8e"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.103.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "3d6261b31993ee867adc74e2f5d870a51d7f771e709b786683b0717d20c664c5"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.103.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "30d01e80f4ee14779ba267639fb323b43b771e65518f623cff4076e703805de3"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
