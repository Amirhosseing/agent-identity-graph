class Aig < Formula
  desc "Blast-radius analysis for AI agents, MCP servers and cloud identities"
  homepage "https://github.com/Amirhosseing/agent-identity-graph"
  version "0.7.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.7.0/aig_0.7.0_darwin_arm64.tar.gz"
      sha256 "f6df18913ac0a55d5d92ae20ba175d524ea11c99d5f562abd3de2d69e8fa9bc6"
    else
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.7.0/aig_0.7.0_darwin_amd64.tar.gz"
      sha256 "3e44b127354c511d68a1ccc9431551884611a7f66a3698a95ac45bdd867fc4a5"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.7.0/aig_0.7.0_linux_arm64.tar.gz"
      sha256 "9b86b8554b28a033b76c2801a09ce4fd17aa5b66dd2f5f731e77d4b18a3a1f13"
    else
      url "https://github.com/Amirhosseing/agent-identity-graph/releases/download/v0.7.0/aig_0.7.0_linux_amd64.tar.gz"
      sha256 "eb86182b57801cd8ac60545137d73e937ebec3a5f2996b9c8c424f2f984a67e3"
    end
  end

  def install
    bin.install Dir["*/aig"].first => "aig"
  end

  test do
    assert_match "aig 0.7.0", shell_output("#{bin}/aig version")
  end
end
