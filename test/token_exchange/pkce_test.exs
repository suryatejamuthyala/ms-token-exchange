defmodule TokenExchange.PKCETest do
  use ExUnit.Case, async: true

  alias TokenExchange.PKCE

  # RFC 7636 Appendix B test vector
  @verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

  test "S256 matches the RFC 7636 appendix B vector" do
    assert PKCE.challenge(@verifier, "S256") == @challenge
    assert :ok = PKCE.verify(@challenge, @verifier, "S256")
  end

  test "plain method" do
    assert :ok = PKCE.verify(@verifier, @verifier, "plain")
  end

  test "mismatched verifier is rejected" do
    other = PKCE.generate_verifier()
    assert {:error, _} = PKCE.verify(@challenge, other, "S256")
  end

  test "missing or malformed verifier is rejected" do
    assert {:error, "code_verifier is required"} = PKCE.verify(@challenge, nil, "S256")
    assert {:error, "malformed code_verifier"} = PKCE.verify(@challenge, "short", "S256")
  end

  test "verifier without a registered challenge is rejected (downgrade protection)" do
    assert {:error, _} = PKCE.verify(nil, @verifier, nil)
    assert :ok = PKCE.verify(nil, nil, nil)
  end

  test "challenge validation" do
    assert {:ok, @challenge, "S256"} = PKCE.validate_challenge(@challenge, "S256")
    assert {:error, _} = PKCE.validate_challenge(@challenge, "S512")
    assert {:error, _} = PKCE.validate_challenge("too-short", "S256")
    assert {:ok, nil, nil} = PKCE.validate_challenge(nil, nil)
  end

  test "generated verifiers are valid" do
    v = PKCE.generate_verifier()
    assert :ok = PKCE.verify(PKCE.challenge(v, "S256"), v, "S256")
  end
end
