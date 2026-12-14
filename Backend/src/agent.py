"""Chat agent. Tools come from the MCP servers of the plugins the user has connected."""
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage

import httpx
from langchain_core.tools import StructuredTool
from langchain_groq import ChatGroq
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.checkpoint.memory import MemorySaver
from langgraph.prebuilt import ToolNode, create_react_agent
from sqlalchemy.orm import Session

from src import google, plugins
from .config import get_settings
from .db import User, utcnow

settings = get_settings()

GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"

BASE_PROMPT = (
    "You are a helpful assistant. Be concise. "
    "If a tool fails, explain what went wrong instead of guessing."
)
TOOLS_PROMPT = (
    " You can use the user's connected Google services through tools. Look things up with the tools "
    "instead of guessing. To write an email without sending, create a draft. Use send_email only when "
    "the user explicitly asks you to send: first show the recipient, subject and body and wait for "
    "their confirmation, then call it with confirmed=true. Never claim an email was sent unless the "
    "tool result says so."
)

_memory = MemorySaver()  # chat history per thread, in memory (use a DB-backed checkpointer in production)


@dataclass
class _Entry:
    agent: object
    expires_at: datetime | None
    plugin_ids: tuple[str, ...]


_cache: dict[int, _Entry] = {}


def _text_of(message) -> str:
    content = message.content
    if isinstance(content, str):
        return content
    return "".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")


def _make_send_email_tool(token: str) -> StructuredTool:
    async def send_email(to: str, subject: str, body: str, confirmed: bool = False) -> str:
        """Send a plain-text email from the user's Gmail. Set confirmed=true only after the user has
        approved the exact recipient, subject and body in this conversation."""
        if not confirmed:
            return "Not sent. Show the user the recipient, subject and body and ask them to confirm."
        msg = EmailMessage()
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(body)
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(GMAIL_SEND_URL, headers={"Authorization": f"Bearer {token}"}, json={"raw": raw})
        if r.status_code >= 400:
            return f"Gmail send failed ({r.status_code}): {r.text[:300]}"
        return "Email sent."

    return StructuredTool.from_function(coroutine=send_email, name="send_email")


async def _build(access: google.GoogleAccess | None, connected: list[plugins.Plugin]) -> _Entry:
    tools = []
    if access and connected:
        headers = {"Authorization": f"Bearer {access.token}"}
        if settings.google_cloud_project:
            headers["x-goog-user-project"] = settings.google_cloud_project
        servers = {
            p.id: {"transport": "streamable_http", "url": p.mcp_url, "headers": headers}
            for p in connected if p.mcp_url
        }
        if servers:
            tools = await MultiServerMCPClient(servers).get_tools()
            # Every send goes through our confirmed send_email tool, not the MCP server's own.
            tools = [t for t in tools if "send" not in t.name.lower()]
        if any(p.id == "gmail" for p in connected):
            tools.append(_make_send_email_tool(access.token))

    llm = ChatGroq(model=settings.agent_model, api_key=settings.groq_api_key, temperature=0)
    agent = create_react_agent(
        llm,
        ToolNode(tools, handle_tool_errors=True),  # a failing tool returns its error text to the model
        prompt=BASE_PROMPT + (TOOLS_PROMPT if tools else ""),
        checkpointer=_memory,
    )
    return _Entry(agent, access.expires_at if access else None, tuple(sorted(p.id for p in connected)))


async def _get_agent(db: Session, user: User) -> object:
    connected = plugins.connected_plugins(db, user)
    ids = tuple(sorted(p.id for p in connected))

    entry = _cache.get(user.id)
    if entry and entry.plugin_ids == ids:
        # No plugins: nothing expires. With plugins: rebuild before the Google token (~1h) runs out.
        if not ids or (entry.expires_at and entry.expires_at - utcnow() > timedelta(minutes=5)):
            return entry.agent

    access = await google.get_google_access(db, user) if connected else None  # may raise ReauthRequired
    entry = _cache[user.id] = await _build(access, connected)
    return entry.agent


async def run_chat(db: Session, user: User, thread_id: str, message: str) -> str:
    agent = await _get_agent(db, user)
    config = {"configurable": {"thread_id": f"{user.id}:{thread_id}"}}
    result = await agent.ainvoke({"messages": [{"role": "user", "content": message}]}, config=config)
    return _text_of(result["messages"][-1])