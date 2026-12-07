class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.106.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.106.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "c5dbbc1b7311f93ead5dc95869d5a4d9cddd94dd01eac0e1d04f18539be4b5cc"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.106.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "cfa8f501546b0ad1b2b5b73a796b3725215c84244e34be85d4bd88d08afdd1ea"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.106.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "e06dace2bcb323b609f4ea943df8844ea81181cbc020be531993625dad9f6be5"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.106.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "eac600e01f0508d71f2764aee2b6a012eb97fba8d8382ce0c9ffc556fc200de8"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
