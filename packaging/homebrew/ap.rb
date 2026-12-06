class Ap < Formula
  desc "Pure-Rust 37-tool MCP server & CLI for AI coding agents"
  homepage "https://github.com/xgbtxy/ap"
  version "2.96.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.96.2/ap-aarch64-apple-darwin.tar.gz"
      sha256 "7b24da824dc55a8d93cf10993b83b5463647fde20ea0a23404a29d3b2eb132e4"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.96.2/ap-x86_64-apple-darwin.tar.gz"
      sha256 "19cc0a8e4aea8c7bdd5c655cede424934282421b7722e67466e7bd826c7a711c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/xgbtxy/ap/releases/download/v2.96.2/ap-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6e26eaf18c54805dd8d7f8fc8929c42d2bb1597cb0cadb192b4b6ff26ca08634"
    end
    on_intel do
      url "https://github.com/xgbtxy/ap/releases/download/v2.96.2/ap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "e09746f197272c7f6a6bda1aaca1170f3ffdec4bde4dead5b4575c01cc3c4239"
    end
  end

  def install
    bin.install "ap"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ap --version")
  end
end
