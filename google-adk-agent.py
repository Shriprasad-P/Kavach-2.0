#!/usr/bin/env python3
"""Run one source-bounded repair agent through Google's ADK and local Ollama."""

import asyncio
import json
import os
import re
import sys
from urllib.parse import urlparse


def validate_local_base(value):
    parsed = urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
        raise ValueError("Google ADK is restricted to a loopback Ollama endpoint.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("The local Ollama endpoint contains unsupported URL fields.")
    return value.rstrip("/")


async def run(payload):
    from google.adk.agents import Agent
    from google.adk.integrations.openai import OpenAILlm
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    model = str(payload.get("model") or "").strip()
    prompt = str(payload.get("prompt") or "")
    instruction = str(payload.get("instruction") or "")
    agent_name = str(payload.get("agent") or "repair")
    base_url = validate_local_base(os.environ.get("KAVACH_ADK_MODEL_BASE", ""))
    if not model or not prompt or not instruction:
        raise ValueError("Google ADK input is incomplete.")

    if agent_name == "detection-analysis":
        schema = {"type": "object", "properties": {"explanation": {"type": "string"}, "severity": {"type": "string"}, "confidence": {"type": "string"}, "uncertainties": {"type": "array", "items": {"type": "string"}}}, "required": ["explanation", "severity", "confidence", "uncertainties"]}
    elif agent_name == "attack-path":
        schema = {"type": "object", "properties": {"validated": {"type": "boolean"}, "paths": {"type": "array", "items": {"type": "object", "properties": {"nodes": {"type": "array", "items": {"type": "object", "properties": {"path": {"type": "string"}, "line": {"type": "integer"}}, "required": ["path", "line"]}}, "summary": {"type": "string"}}, "required": ["nodes", "summary"]}}, "uncertainties": {"type": "array", "items": {"type": "string"}}}, "required": ["validated", "paths", "uncertainties"]}
    else:
        schema = {"type": "object", "properties": {"explanation": {"type": "string"}, "affected_files": {"type": "array", "items": {"type": "string"}}, "unified_diff": {"type": "string"}, "old_text": {"type": "string"}, "new_text": {"type": "string"}, "tests": {"type": "array", "items": {"type": "string"}}, "risks": {"type": "array", "items": {"type": "string"}}}, "required": ["explanation", "affected_files", "unified_diff", "old_text", "new_text", "tests", "risks"]}

    agent = Agent(
        name="kavach_" + "".join(c if c.isalnum() else "_" for c in agent_name.lower())[:40],
        model=OpenAILlm(model=model, api_key="local-ollama", base_url=base_url),
        instruction=instruction + "\nReturn only the requested JSON object. Do not use tools or execute code.",
        output_schema=schema,
        generate_content_config=types.GenerateContentConfig(
            max_output_tokens=1200 if agent_name == "fix-generation" else 500,
            temperature=0.1,
            response_mime_type="application/json",
        ),
    )
    sessions = InMemorySessionService()
    runner = Runner(agent=agent, app_name="kavach_security_repair", session_service=sessions)
    session = await sessions.create_session(
        app_name="kavach_security_repair", user_id="local_repair", session_id="repair_agent"
    )
    final_text = ""
    async for event in runner.run_async(
        user_id="local_repair",
        session_id=session.id,
        new_message=types.Content(role="user", parts=[types.Part.from_text(text=prompt)]),
    ):
        if event.is_final_response() and event.content and event.content.parts:
            final_text = "".join(part.text or "" for part in event.content.parts)
    if not final_text:
        raise RuntimeError("The Google ADK agent returned no final response.")
    cleaned = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", final_text, flags=re.IGNORECASE)
    result = None
    decoder = json.JSONDecoder()
    for index, char in enumerate(cleaned):
        if char != "{":
            continue
        try:
            candidate, _ = decoder.raw_decode(cleaned[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            result = candidate
            break
    if result is None:
        raise ValueError("The Google ADK response did not contain a JSON object.")
    if not isinstance(result, dict):
        raise ValueError("The Google ADK response must be a JSON object.")
    return result


def main():
    payload = json.loads(sys.stdin.read())
    if not isinstance(payload, dict):
        raise ValueError("ADK input must be a JSON object.")
    sys.stdout.write(json.dumps(asyncio.run(run(payload)), ensure_ascii=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.stderr.write(str(error).replace("\n", " ")[:600] or "Google ADK agent failed.")
        sys.exit(1)
