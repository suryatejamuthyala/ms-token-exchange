defmodule TokenExchange.StoreTest do
  use ExUnit.Case

  alias TokenExchange.Store

  setup do
    Store.reset!()
    :ok
  end

  test "expired entries are reported and swept" do
    Store.put_code("c1", %{expires_at: Store.now() - 1})
    Store.put_code("c2", %{expires_at: Store.now() + 60})

    assert {:error, :expired} = Store.get_code("c1")
    assert {:ok, _} = Store.get_code("c2")

    Store.sweep()
    assert {:error, :not_found} = Store.get_code("c1")
    assert {:ok, _} = Store.get_code("c2")
  end

  test "revoke_family removes only that family" do
    exp = Store.now() + 60
    Store.put_refresh("a", %{family_id: "f1", expires_at: exp})
    Store.put_refresh("b", %{family_id: "f1", expires_at: exp})
    Store.put_refresh("c", %{family_id: "f2", expires_at: exp})

    Store.revoke_family("f1")
    assert {:error, :not_found} = Store.get_refresh("a")
    assert {:error, :not_found} = Store.get_refresh("b")
    assert {:ok, _} = Store.get_refresh("c")
  end
end
