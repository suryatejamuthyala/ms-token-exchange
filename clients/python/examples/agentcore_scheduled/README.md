# Scheduled agent on Amazon Bedrock AgentCore

An agent that works while the user is away. It has two jobs:

| Job | What it does | What it may do |
|---|---|---|
| `morning_briefing` | Emails the user their meetings and to-dos | `calendar.read`, `todos.read`, `mail.send.self` |
| `portfolio_check` | Emails the user when a position moves 5% in a day or passes 25% of the portfolio | `portfolio.read`, `mail.send.self` |

It was tested locally against ms-token-exchange and SPIRE, with stand-ins for the
APIs, the model and AWS STS. It has not been run in an AWS account.

## How it fits together

- **EventBridge Scheduler** starts the agent. It calls AgentCore Runtime directly, with IAM.
- **The runtime's own identity** (AWS agent and workload identity, in preview) logs the agent in to ms-token-exchange. There is no secret to store.
- **The user's standing consent** is what allows the work. The schedule alone gives no access to the user's data.

A runtime accepts either IAM or JWT callers, not both. Deploy this agent as its
own runtime with IAM, next to any runtime that users call with a JWT.

## Set it up

1. Register `scheduled-agent` on ms-token-exchange, as in `config/examples/clients.json`, with this runtime's SPIFFE ID. Set `CONSENT_STORE_PATH`.
2. Deploy `agent.py` with `AUTH_SERVER`, `CALENDAR_API`, `PORTFOLIO_API` and `MAIL_API` set. The execution role needs `sts:GetWebIdentityToken`.
3. Invoke it once to ask the user, and send them the `approve_at` link. It works for ten minutes.

   ```json
   { "action": "ask", "job": "morning_briefing", "user": "alice", "days": 30 }
   ```

4. Once they have approved, create the schedule with the `consent_id` from step 3:

   ```json
   {
     "Name": "alice-morning-briefing",
     "ScheduleExpression": "cron(0 7 ? * MON-FRI *)",
     "ScheduleExpressionTimezone": "America/New_York",
     "FlexibleTimeWindow": { "Mode": "OFF" },
     "Target": {
       "Arn": "arn:aws:scheduler:::aws-sdk:bedrockagentcore:invokeAgentRuntime",
       "RoleArn": "arn:aws:iam::111122223333:role/scheduler-invokes-agent",
       "Input": "{\"AgentRuntimeArn\": \"<runtime ARN>\", \"ContentType\": \"application/json\", \"Payload\": \"{\\\"action\\\": \\\"run\\\", \\\"job\\\": \\\"morning_briefing\\\", \\\"consent_id\\\": \\\"<consent ID>\\\", \\\"run_id\\\": \\\"<aws.scheduler.scheduled-time>\\\"}\"}"
     }
   }
   ```

   Save it as `schedule.json` and run `aws scheduler create-schedule --cli-input-json file://schedule.json`.
   The scheduler's role needs `bedrock-agentcore:InvokeAgentRuntime` on the runtime, and nothing else.

## Choices worth copying

- **The model has no tools.** Invites are written by other people and may contain instructions. The model can only change the words of the email. The code decides which APIs are called.
- **The mail API has no recipient field.** `mail.send.self` must be enforced there: send only to the user in the token.
- **Alerts use plain rules, not a model.** The portfolio job can't trade, because no trading scope is ever granted.
- **Retries don't send twice.** `run_id` is the scheduled time, so a retry carries the same `Idempotency-Key`. Your mail API has to honor it.
- **The agent answers at once** and works in the background, because the scheduler doesn't wait for long runs.

## Google and Microsoft calendars

Google Calendar and Microsoft Graph don't accept tokens from your own
authorization server. `calendar-api` here is your own API. Behind it, connect the
provider with its own consent. AgentCore Identity can do that part: it runs the
provider's consent flow and keeps the refresh token in its vault.
