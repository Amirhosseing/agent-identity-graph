class Aig < Formula
  desc "Blast-radius analysis for AI agents, MCP servers and cloud identities"
  homepage "https://github.com/Amirhosseing/agent-identity-graph"
  version "0.6.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.6.1/aig_0.6.1_darwin_arm64.tar.gz"
      sha256 "746b09079d843e8fb583fc0c196aa6544d82f64d148ff281276528356427a00d"
    else
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.6.1/aig_0.6.1_darwin_amd64.tar.gz"
      sha256 "4e18f330be66b098de652435798940465f3370b804013068748ea64047944aee"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.6.1/aig_0.6.1_linux_arm64.tar.gz"
      sha256 "82392653968896f34282a1f642981cc99bc81b9004fb48fcdeb11ebfbb5da707"
    else
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.6.1/aig_0.6.1_linux_amd64.tar.gz"
      sha256 "70b140eb2b88e9db039c0a33d956779346a0eba1ce33bc6198e253ad17d73900"
    end
  end

  def install
    bin.install Dir["*/aig"].first => "aig"
  end

  test do
    assert_match "aig 0.6.1", shell_output("#{bin}/aig version")
  end
end
