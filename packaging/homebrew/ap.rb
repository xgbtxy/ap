class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.102.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.102.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "6ec58785f161bf8e0c7b1ac01f1d4efede8358be94d8b92559682d711663d69b"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.102.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "7f8a169ecc6f71f4722b9c53db1ddd603a82ab20a5a805666d36be07cdb8b956"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.102.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d8df6e6dcbca0d1d89b22446dd58a9da7f9c4641fa56573c953916d8cf193d56"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.102.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "9be88c0e7bf8e18ffb648daa869104298bc07d5a2afa94f6ce2fc9fb9313aa54"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
