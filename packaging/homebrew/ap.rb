class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.104.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.104.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "913389c7a60ba85e358a13fc14f83bb750c351123e2d98949c1786cf1968eafc"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.104.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "9d032258878e45647067a2d4045723d6c2377918366451891235a50fbfc92dc4"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.104.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "552726be16bfebd99a7e1b1c9a7e201b122de653c9b45998ada8a0424959880f"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.104.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "4c1bc14217d2a52f092f535543053b93a1f0cdb34ae53ca2cf46bb52b8ec9245"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
