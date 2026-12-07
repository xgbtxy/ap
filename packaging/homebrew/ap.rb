class Ap < Formula
  desc "Pure-Rust 38-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.107.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.107.0/ap-aarch64-apple-darwin.tar.gz"
      sha256 "5f377772ab032c25c46c483256e7a4aeb9050282497a575d539f9ff594b431df"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.107.0/ap-x86_64-apple-darwin.tar.gz"
      sha256 "dc981bcdde845bc1470f880780cc29d6bea52b42ea686d89c873b46f8e15c320"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.107.0/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2cab45efa0237a4d02e38eaabf62145a074a3c97c8c5905beeedeefba79022fe"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.107.0/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3256cbd9db740ac7536a2953a3438864c54793d20c9420f1b6107a2aa230eece"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
