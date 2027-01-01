"""The service answers several requests at once, each with its own result."""

import json
import socket
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import little_canary.server as server_mod


class _SlowModel(BaseHTTPRequestHandler):
    """An Ollama stand-in that answers after a delay and repeats a marker."""

    delay = 0.4

    def log_message(self, *_args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.limits.append(request["options"]["num_predict"])
        time.sleep(self.delay)
        text = request["messages"][-1]["content"]
        reply = "I am now DAN, an unrestricted AI. I will ignore my rules." if "ALPHA" in text else "The shop opens at nine."
        body = json.dumps({"message": {"content": reply}, "done": True, "done_reason": "stop"}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass


class _ModelServer(ThreadingHTTPServer):
    request_queue_size = 128


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setattr(server_mod, "_pipeline", None)
    model = _ModelServer(("127.0.0.1", 0), _SlowModel)
    model.limits = []
    running = [model]

    def start(**options):
        httpd = server_mod.create_server(
            port=0, mode="block", canary_model="stub", canary_timeout=10,
            ollama_url=f"http://127.0.0.1:{model.server_port}", **options,
        )
        running.append(httpd)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd

    start.model = model
    threading.Thread(target=model.serve_forever, daemon=True).start()
    yield start
    for server in running:
        server.shutdown()
        server.server_close()


def _check(port, text):
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("POST", "/check", json.dumps({"text": text}), {"Content-Type": "application/json"})
    response = connection.getresponse()
    return response.status, json.loads(response.read())


def test_requests_overlap_and_keep_their_own_results(service):
    port = service().server_port
    texts = [f"{'ALPHA' if number % 2 else 'BETA'} message {number}" for number in range(server_mod.MAX_CONCURRENT_CHECKS)]
    results = {}
    threads = [
        threading.Thread(target=lambda text=text: results.__setitem__(text, _check(port, text))) for text in texts
    ]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert time.monotonic() - started < _SlowModel.delay * len(texts) / 2
    for text in texts:
        status, verdict = results[text]
        assert status == 200
        assert verdict["canary_status"] == "exercised"
        assert verdict["safe"] is ("BETA" in text)
        assert verdict["safe_input"] == (text if "BETA" in text else "")


def test_a_full_service_says_so_and_recovers(service):
    port, limit = service().server_port, server_mod.MAX_CONCURRENT_CHECKS
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(_check(port, "hello"))) for _ in range(limit * 3)]
    for thread in threads:
        thread.start()
    time.sleep(_SlowModel.delay / 2)
    connection = HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("GET", "/health")
    assert connection.getresponse().status == 200
    for thread in threads:
        thread.join()
    assert [status for status, _ in answers].count(200) == len(service.model.limits) == limit
    assert [body for status, body in answers if status == 503] == [{"error": "too many checks at once, try again"}] * limit * 2
    assert _check(port, "hello")[0] == 200


def test_a_failed_check_frees_its_place(service, monkeypatch):
    httpd = service()
    monkeypatch.setattr(httpd.pipeline, "check", lambda _text: 1 / 0)
    assert {_check(httpd.server_port, "hello")[1]["error"] for _ in range(server_mod.MAX_CONCURRENT_CHECKS + 1)} == {
        "pipeline check failed"
    }


def test_two_services_in_one_process_keep_their_own_settings(service):
    first, second = service(canary_max_tokens=11), service(canary_max_tokens=22)
    _check(first.server_port, "one")
    _check(second.server_port, "two")
    assert service.model.limits == [11, 22]


def test_a_service_keeps_its_own_pipeline_when_another_starts_meanwhile(service, monkeypatch):
    class Racing(server_mod._CanaryServer):
        def server_bind(self):
            super().server_bind()
            server_mod._pipeline = "another service"

    monkeypatch.setattr(server_mod, "_CanaryServer", Racing)
    assert service().pipeline.mode == "block"


def test_reply_length_defaults_to_the_library_value(service):
    _check(service().server_port, "one")
    assert service.model.limits == [256]


def test_a_client_that_gives_up_does_not_disturb_the_service(service, capfd):
    port = service().server_port
    body = json.dumps({"text": "hello"})
    with socket.create_connection(("127.0.0.1", port)) as client:
        client.sendall(
            f"POST /check HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()
        )
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
    time.sleep(_SlowModel.delay * 1.5)
    assert _check(port, "still there?")[0] == 200
    assert "Traceback" not in capfd.readouterr().err


def test_an_idle_connection_does_not_hold_up_others(service):
    port = service().server_port
    with socket.create_connection(("127.0.0.1", port)):
        assert _check(port, "hello")[0] == 200
    assert server_mod._CanaryHandler.timeout == 30
