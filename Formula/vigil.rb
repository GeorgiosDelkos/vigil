# The Homebrew formula for Vigil's command-line tool. release.yml fills in the version and the
# archive's SHA-256, and attaches the result to the release; it is committed as Formula/vigil.rb,
# which makes this repository a tap (README, "Releasing").
class Vigil < Formula
  desc "Find which new vulnerabilities affect your Mac, repositories and servers"
  homepage "https://github.com/GeorgiosDelkos/vigil"
  url "https://github.com/GeorgiosDelkos/vigil/releases/download/v0.8.0/vigil-0.8.0-macos-universal.tar.gz"
  sha256 "495cbfc0feeeec1aca854c93c39a742d99c33e2f9b3013e3d64c45e79a2c1087"
  license "MIT"

  depends_on :macos

  def install
    bin.install "vigil"
  end

  test do
    assert_equal "vigil #{version}", shell_output("#{bin}/vigil --version").strip
  end
end
