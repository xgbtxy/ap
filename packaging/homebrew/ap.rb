class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.100.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.100.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "9e8565785176f67b30c798ffdd6e5429feb2fa6c0c364d5bb3bcf210e3fed3a2"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.100.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "7d87df829757e0445d71d18bcd4e307fb41ad95c4b56cf420d17a14c487e7a29"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.100.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2d2b4d42343e77b31f586a97187aa5349e06826b2c1a7806230ec362c80a940a"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.100.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "7bd2528b1249cd4a1852b58af13b120ba313433ec3a4871fa45a46650ac1a95d"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
