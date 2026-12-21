# Homebrew Formula template for allkey.
# On tagged releases (`v*`), `.github/workflows/release.yml` renders an updated
# `allkey.rb` via `scripts/render-homebrew-formula.sh`, attaches it to the GitHub
# Release, and (when `secrets.HOMEBREW_TAP_TOKEN` is configured) automatically
# pushes `Formula/allkey.rb` to `vars.HOMEBREW_TAP_REPO` (default: `jqlong17/homebrew-tap`).
#
# Users install and upgrade via:
#   brew tap jqlong17/tap
#   brew install allkey
#   allkey update   # automatically detects Homebrew Cellar and delegates to `brew upgrade`
class Allkey < Formula
  desc "AI-blind age-encrypted secret, VPN & dev credential CLI + MCP server"
  homepage "https://github.com/jqlong17/allkey"
  version "0.4.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/jqlong17/allkey/releases/download/v#{version}/allkey-macos-arm64.tar.gz"
      sha256 "f8afefc8328e14d246af84ca8cd82607bd1b0c3996f4a45dd43505499f22c163"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/jqlong17/allkey/releases/download/v#{version}/allkey-linux-x86_64.tar.gz"
      sha256 "fb476d2630d51019a5d6b83019a18f2704d90643639e6327159e9a7e8169a5dc"
    end

    on_arm do
      url "https://github.com/jqlong17/allkey/releases/download/v#{version}/allkey-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256_ON_NEXT_TAGGED_RELEASE"
    end
  end

  def install
    if OS.mac? && Hardware::CPU.arm?
      bin.install "allkey-macos-arm64" => "allkey"
    elsif OS.linux? && Hardware::CPU.intel?
      bin.install "allkey-linux-x86_64" => "allkey"
    elsif OS.linux? && Hardware::CPU.arm?
      bin.install "allkey-linux-arm64" => "allkey"
    else
      odie "Prebuilt binary is available for macOS arm64 and Linux x86_64/arm64; build from source with `cargo install allkey --locked`."
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/allkey --version")
  end
end
