class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.112.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.112.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "0f62591a77a2b0c5f3a48bc164c30f2f0a9d2a9d9be8962f6482dce0a3073c80"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.112.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "a38b544dcaf8b7bc6c57da1d6a3af30e5bab53c406b7393c9770f97f6570ef14"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.112.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "88c692d7ce40f77bb01117ee6ac1ae9a45c451ba4fcfcb7cebfb3dc526c6e062"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.112.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "81e11d264a88cc0cf5f106e19dcff94de2abe59aa332db85dfbc3b53ff466df6"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
