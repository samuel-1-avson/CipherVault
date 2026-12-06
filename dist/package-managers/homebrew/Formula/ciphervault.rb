class Ciphervault < Formula
  desc "Decentralized, zero-knowledge encrypted version control for confidential files"
  homepage "https://github.com/samuel-1-avson/CipherVault"
  version "1.0.41"
  license "MIT OR Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.41/ciphervault-v1.0.41-aarch64-apple-darwin.tar.gz"
      sha256 "f967b02a55f8d1b01e507e058390d99bff3b440227204c2416db89db0731949a"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.41/ciphervault-v1.0.41-x86_64-apple-darwin.tar.gz"
      sha256 "a93826a89f47d478cb5eddef3ff2b225eab420557c725790f9b9aa084f2dd14c"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.41/ciphervault-v1.0.41-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ee01f4c82bb7922b4c15fd10a856814bf222bae52a5e517f3a2e7680e087307d"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.41/ciphervault-v1.0.41-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "589726b4647b2e7a94ff145fc5243f43afd7489bb10e4643eaff6350b62915a7"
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
