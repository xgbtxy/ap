class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.97.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.97.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "b612f23b7c651717c57e3a2d5f3297c5a7d61d1ee146d4557484b9eb5e4a8b51"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.97.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "1168b24c77797e9c44c685ec6cde06ff99b02c1d8862aa0023a131f0a18ea46d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.97.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "b93ab08ced0210490c61bddb48eff5747dd39eb2878dd86b7fc3961c918ffc71"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.97.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "6969f203df54da15c6bd702f7666a7e798009aad8032f5fea47baef667f2e80e"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
