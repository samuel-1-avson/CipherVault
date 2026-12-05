class Ciphervault < Formula
  desc "Decentralized, zero-knowledge encrypted version control for confidential files"
  homepage "https://github.com/samuel-1-avson/CipherVault"
  version "1.0.39"
  license "MIT OR Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.39/ciphervault-v1.0.39-aarch64-apple-darwin.tar.gz"
      sha256 "96231153dc39388d5213c46d8ffc82da6ea8bc144ded57f0cd162786ee29dfa4"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.39/ciphervault-v1.0.39-x86_64-apple-darwin.tar.gz"
      sha256 "8c3257600df42a140c4228fa3f7b679d26a199d024132d8849de8065a4289b7e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.39/ciphervault-v1.0.39-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "63099691ed2cfed94b6b1c28fb3294272d78a2cc6b5db9f3114686646de1f735"
    else
      url "https://github.com/samuel-1-avson/CipherVault/releases/download/v1.0.39/ciphervault-v1.0.39-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "f9daae383c22c68c96174a18e73c3c0eac5a1b333c0f07ca807b2594172ae84c"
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
