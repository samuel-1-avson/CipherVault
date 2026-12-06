class Ciphervault < Formula
  desc "Decentralized, zero-knowledge encrypted version control for confidential files"
  homepage "https://github.com/samuel-1-avson/CipherVault"
  version "1.0.40"
  license "MIT OR Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.40/ciphervault-v1.0.40-aarch64-apple-darwin.tar.gz"
      sha256 "b1d186825c7c719169535d0f721fd7f52a01ef639f9412f244910c8ccd5e2ac4"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.40/ciphervault-v1.0.40-x86_64-apple-darwin.tar.gz"
      sha256 "5126f15830c9e451e454fb9da048e56dd84adb5d541a6bd5084196e6d6d7cb61"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.40/ciphervault-v1.0.40-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d23b6ba92ee3f0875d62afc4a80a6d00d38a7d785b4bd5f21999a7e2468115f9"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.40/ciphervault-v1.0.40-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "fac7d429decc9540399c92ad24a5ddfa38a60413fc600a89ae9525a3a3efc03f"
    end
  end

  def install
    bin.install "bin/ciphervault"
    bin.install "bin/cv"
    bin.install "bin/ciphervault-operator"
    bin.install "bin/ciphervault-agent"
    bin.install "bin/ciphervault-maintenance"

    if Dir.exist?("config")
      (etc/"ciphervault").install Dir["config/*"]
    end
  end

  def caveats
    <<~EOS
      Quick Start (cv and ciphervault are the same tool):
        cv init
        cv track .env
        cv push -m "Initial commit"
        cv diff
        cv run -- npm start
        cv peers
    EOS
  end

  test do
    assert_match "Decentralized, encrypted version control", shell_output("#{bin}/ciphervault --help")
    assert_match "cv node setup", shell_output("#{bin}/cv --help")
  end
end
