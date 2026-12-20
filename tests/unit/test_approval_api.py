from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from gateway.approval_api import make_handler
from gateway.decision.approvals import ApprovalNotFound


class FakeApprovalManager:
    def __init__(self) -> None:
        self.listed_for: list[str] = []
        self.fetched: list[str] = []
        self.submitted: list[dict[str, object]] = []

    def list_pending(self, approver_id: str) -> list[object]:
        self.listed_for.append(approver_id)
        return []

    def get(self, approval_id: str) -> object:
        self.fetched.append(approval_id)
        raise ApprovalNotFound("approval not found")

    def submit_decision(self, **kwargs: object) -> object:
        self.submitted.append(kwargs)
        raise AssertionError("decision must not be submitted for another approver")


def _request(
    url: str,
    *,
    token: str,
    method: str = "GET",
    body: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    data = json.dumps(body).encode() if body is not None else None
    request = Request(  # noqa: S310
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        response = urlopen(request, timeout=2)  # noqa: S310
    except HTTPError as exc:
        response = exc
    with response:
        return response.status, json.loads(response.read())


def test_api_scopes_list_and_show_to_token_approver() -> None:
    manager = FakeApprovalManager()
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        make_handler(
            manager,  # type: ignore[arg-type]
            api_tokens={"approver-1": "token-one", "approver-2": "token-two"},
        ),
    )
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        status, body = _request(
            f"{base_url}/v1/approvals?approver_id=approver-1",
            token="token-one",
        )
        assert status == 200
        assert body == {"approvals": []}
        assert manager.listed_for == ["approver-1"]

        status, body = _request(
            f"{base_url}/v1/approvals?approver_id=approver-2",
            token="token-one",
        )
        assert status == 403
        assert body["error"] == "approver identity mismatch"
        assert manager.listed_for == ["approver-1"]

        status, body = _request(
            f"{base_url}/v1/approvals/approval-1",
            token="token-one",
        )
        assert status == 404
        assert manager.listed_for == ["approver-1", "approver-1"]
        assert manager.fetched == ["approval-1"]

        status, body = _request(
            f"{base_url}/v1/approvals/approval-1/decision",
            token="token-one",
            method="POST",
            body={
                "approver_id": "approver-2",
                "key_id": "key-2",
                "decision": "approve",
                "signature": "00" * 64,
            },
        )
        assert status == 403
        assert body["error"] == "approver identity mismatch"
        assert manager.submitted == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
