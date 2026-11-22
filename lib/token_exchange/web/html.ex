defmodule TokenExchange.Web.HTML do
  @moduledoc "Tiny HTML views for the login/consent and device verification pages."

  import Plug.HTML, only: [html_escape: 1]

  def layout(title, body) do
    """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>#{html_escape(title)}</title>
      <style>
        body { font-family: system-ui, sans-serif; background:#f5f6f8; color:#1d2330; margin:0; }
        main { max-width: 420px; margin: 8vh auto; background:#fff; padding:2rem; border-radius:12px;
               box-shadow:0 2px 12px rgba(0,0,0,.08); }
        h1 { font-size:1.3rem; margin-top:0 } label { display:block; margin:.8rem 0 .3rem; font-size:.9rem }
        input[type=text], input[type=password] { width:100%; padding:.6rem; box-sizing:border-box;
               border:1px solid #c8ccd4; border-radius:6px; font-size:1rem }
        .actions { display:flex; gap:.5rem; margin-top:1.2rem }
        button { flex:1; padding:.65rem; border:0; border-radius:6px; font-size:1rem; cursor:pointer }
        .primary { background:#2f5bea; color:#fff } .secondary { background:#e4e7ec }
        .error { background:#fde8e8; color:#9b1c1c; padding:.6rem; border-radius:6px }
        .ok { background:#e6f6ea; color:#14532d; padding:.6rem; border-radius:6px }
        code, .scopes li { font-family: ui-monospace, monospace; font-size:.85rem }
      </style>
    </head>
    <body><main>#{body}</main></body>
    </html>
    """
  end

  def login(client, scopes, hidden, error) do
    hidden_inputs =
      for {k, v} <- hidden, v not in [nil, ""], into: "" do
        ~s(<input type="hidden" name="#{html_escape(k)}" value="#{html_escape(v)}">)
      end

    layout("Sign in", """
    <h1>Sign in to continue to <strong>#{html_escape(client[:name] || client.client_id)}</strong></h1>
    #{error_block(error)}
    <p>The application is requesting:</p>
    <ul class="scopes">#{Enum.map_join(scopes, "", &"<li>#{html_escape(&1)}</li>")}</ul>
    <form method="post" action="/oauth2/authorize">
      #{hidden_inputs}
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username" autofocus>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password">
      <div class="actions">
        <button class="secondary" name="action" value="deny">Deny</button>
        <button class="primary" name="action" value="approve">Allow</button>
      </div>
    </form>
    """)
  end

  def device_form(user_code, error, message \\ nil) do
    layout("Connect a device", """
    <h1>Connect a device</h1>
    #{error_block(error)}
    #{if message, do: ~s(<p class="ok">#{html_escape(message)}</p>), else: ""}
    <form method="post" action="/device">
      <label for="user_code">Code shown on your device</label>
      <input id="user_code" name="user_code" type="text" value="#{html_escape(user_code || "")}" placeholder="XXXX-XXXX">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password">
      <div class="actions">
        <button class="secondary" name="action" value="deny">Deny</button>
        <button class="primary" name="action" value="approve">Approve</button>
      </div>
    </form>
    """)
  end

  def error_page(title, description) do
    layout(title, """
    <h1>#{html_escape(title)}</h1>
    <p class="error">#{html_escape(description)}</p>
    """)
  end

  defp error_block(nil), do: ""
  defp error_block(error), do: ~s(<p class="error">#{html_escape(error)}</p>)
end
