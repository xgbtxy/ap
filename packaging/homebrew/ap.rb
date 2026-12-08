class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.110.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.110.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "b36c0cdfd97f112009e0fb4c51e7c0d3b39bb1c90653c90ac9b677ec8a8d1d2b"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.110.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "c2f9186520c1222e5e2e2a70c5a040d4326c9083cac9fd89614b85b49a953e3f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.110.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4a5cc19c3d91fa96b712e1029552b916204fbe99170b1b522b81964f453d6444"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.110.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "61153a97f259c85de70dab592428f7a8eb5cf71095abf3b55e981a3474e2be16"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
