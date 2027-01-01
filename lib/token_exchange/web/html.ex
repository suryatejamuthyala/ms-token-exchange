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
        .danger { background:#b42318; color:#fff } .muted { color:#5b6472; font-size:.9rem }
        .card { border:1px solid #d9dde4; border-radius:8px; padding:1rem; margin:1rem 0 }
        .card h2 { font-size:1rem; margin:0 } blockquote { margin:.8rem 0; padding-left:.8rem;
               border-left:3px solid #c8ccd4 }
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

  def consent_request(consent, client, error) do
    name = html_escape(client[:name] || client.client_id)

    layout("Allow an agent to work for you", """
    <h1><strong>#{name}</strong> wants to work for you while you are away</h1>
    #{error_block(error)}
    <p>It says this is for:</p>
    <blockquote>#{html_escape(consent.purpose)}</blockquote>
    <p>It will be able to:</p>
    #{abilities(consent, client)}
    <p>At: #{html_escape(Enum.join(consent.aud, ", "))}</p>
    <p>For <strong>#{consent.days} #{if consent.days == 1, do: "day", else: "days"}</strong>,
      without asking you again. You can stop it at any time at <code>/consents</code>.</p>
    <form method="post">
      #{credentials()}
      <div class="actions">
        <button class="secondary" name="action" value="deny">Deny</button>
        <button class="primary" name="action" value="approve">Allow</button>
      </div>
    </form>
    """)
  end

  def consent_done(:approve) do
    layout("Access allowed", """
    <h1>Access allowed</h1>
    <p class="ok">The agent can now work for you. To stop it, go to <a href="/consents">your agents</a>.</p>
    """)
  end

  def consent_done(:deny) do
    layout("Request denied", """
    <h1>Request denied</h1>
    <p>The agent did not get access.</p>
    """)
  end

  def consents_login(error) do
    layout("Your agents", """
    <h1>Agents working for you</h1>
    #{error_block(error)}
    <p>Sign in to see them or to remove their access.</p>
    <form method="post" action="/consents">
      #{credentials()}
      <div class="actions"><button class="primary">Sign in</button></div>
    </form>
    """)
  end

  def consents(consents, session, message) do
    layout("Your agents", """
    <h1>Agents working for you</h1>
    #{if message, do: ~s(<p class="ok">#{html_escape(message)}</p>), else: ""}
    #{if consents == [], do: "<p>No agent has standing access.</p>", else: ""}
    #{Enum.map_join(consents, "", &consent_card(&1, session))}
    """)
  end

  defp consent_card({consent, client}, session) do
    """
    <div class="card">
      <h2>#{html_escape(client[:name] || client.client_id)}</h2>
      <p>#{html_escape(consent.purpose)}</p>
      #{abilities(consent, client)}
      <p class="muted">Until #{date(consent.expires_at)}.
        #{if consent.last_used_at, do: "Last used #{time(consent.last_used_at)}.", else: "Not used yet."}</p>
      <form method="post" action="/consents">
        <input type="hidden" name="session" value="#{html_escape(session)}">
        <div class="actions">
          <button class="danger" name="revoke" value="#{html_escape(consent.id)}">Remove access</button>
        </div>
      </form>
    </div>
    """
  end

  defp abilities(consent, client) do
    items =
      Enum.map_join(consent.scopes, "", fn scope ->
        case client[:scope_descriptions][scope] do
          nil -> "<li>#{html_escape(scope)}</li>"
          text -> "<li>#{html_escape(text)} <code>#{html_escape(scope)}</code></li>"
        end
      end)

    "<ul>#{items}</ul>"
  end

  defp credentials do
    """
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password">
    """
  end

  defp date(unix), do: unix |> DateTime.from_unix!() |> Calendar.strftime("%d %b %Y")
  defp time(unix), do: unix |> DateTime.from_unix!() |> Calendar.strftime("%d %b %Y %H:%M UTC")

  def error_page(title, description) do
    layout(title, """
    <h1>#{html_escape(title)}</h1>
    <p class="error">#{html_escape(description)}</p>
    """)
  end

  defp error_block(nil), do: ""
  defp error_block(error), do: ~s(<p class="error">#{html_escape(error)}</p>)
end
