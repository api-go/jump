"""End-to-end check using disposable OpenSSH keys and loopback listeners."""

import json
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
import base64
from pathlib import Path


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def until(check):
    for _ in range(100):
        if check():
            return
        time.sleep(0.05)
    raise AssertionError("condition not reached")


def listening(number):
    try:
        with socket.create_connection(("127.0.0.1", number), timeout=0.1):
            return True
    except OSError:
        return False


def verify_installer(directory, port, script, login_key):
    if os.getuid() == 0:
        return  # The installer explicitly refuses root accounts.
    tools = directory / "installer-tools"
    home = directory / "installer-home"
    tools.mkdir()
    home.mkdir()
    commands = directory / "service-calls"

    def program(name, source):
        executable = tools / name
        executable.write_text(source)
        executable.chmod(0o700)

    program("curl", f"""#!{sys.executable}
import os, sys
args = sys.argv[1:]
args[args.index("--proto") + 1] = "=http"
args[-1] = "http://127.0.0.1:{port}/api/enroll"
os.execv({shutil.which("curl")!r}, ["curl", *args])
""")
    program("systemctl", '#!/bin/sh\nprintf "%s\n" "$*" >> "$JUMP_TEST_COMMANDS"\n')
    program("loginctl", '#!/bin/sh\nif [ "$1" = show-user ]; then echo no; else printf "%s\n" "$*" >> "$JUMP_TEST_COMMANDS"; fi\n')
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               PATH=f'{tools}:{os.environ["PATH"]}', JUMP_TEST_COMMANDS=str(commands),
               JUMP_SSHD_HOST_KEY_FILE=str(directory / "host.pub"))
    program("hostname", "#!/bin/sh\necho Installed\n")
    installer = directory / "register.sh"
    installer.write_bytes(script)
    arguments = ["sh", installer]
    subprocess.run(arguments, check=True, env=env, timeout=10)
    registration = home / ".ssh/jump-installed/registration.pub"
    original_key = registration.read_text()
    subprocess.run(arguments, check=True, env=env, timeout=10)
    assert registration.read_text() == original_key
    authorized = (home / ".ssh/authorized_keys").read_text()
    assert authorized.count("restrict,pty " + " ".join(login_key.split()[:2])) == 1
    assert "enable jump-node-installed.service" in commands.read_text()
    assert "restart jump-node-installed.service" in commands.read_text()
    unit = home / ".config/systemd/user/jump-node-installed.service"
    assert "WantedBy=default.target" in unit.read_text()
    config = home / ".ssh/jump-installed/ssh_config"
    assert "StrictHostKeyChecking yes" in config.read_text()
    assert "RemoteForward 127.0.0.1:44001 127.0.0.1:22" in config.read_text()


def integration(directory):
    environment = dict(os.environ, GOWORK="off")
    if os.getenv("JUMP_TEST_EXPIRY"):
        source = Path("temporary.go").resolve()
        short = directory / "temporary.go"
        short.write_text(source.read_text().replace("10 * time.Minute", "3 * time.Second"))
        overlay = directory / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(source): str(short)}}))
        environment["GOFLAGS"] = f"-overlay={overlay}"
    binary = directory / "jump"
    subprocess.run(["go", "build", "-o", binary, "."], check=True, env=environment)
    for key in ("host", "jump-host", "target-login", "node", "operator", "denied", "invited"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / key], check=True)

    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", directory / "host-ecdsa"], check=True)

    for name in ("jump-host", "target-login"):
        private = directory / name
        subprocess.run([binary, "-seal-key", private], check=True)
        sealed = private.read_bytes()
        assert sealed.startswith(b"jump:confAES:v1\n")
        subprocess.run([binary, "-seal-key", private], check=True)
        assert private.read_bytes() == sealed

    def public(key):
        return (directory / (key + ".pub")).read_text().strip()

    target_port, jump_port, admin_port = port(), port(), port()
    account = subprocess.check_output(["id", "-un"], text=True).strip()
    sshd_config = directory / "sshd.conf"
    sshd_config.write_text(
        f"Port {target_port}\nListenAddress 127.0.0.1\nHostKey {directory}/host\nHostKey {directory}/host-ecdsa\n"
        f"AuthorizedKeysFile {directory}/target-login.pub\nPidFile {directory}/sshd.pid\n"
        "PasswordAuthentication no\nUsePAM no\nStrictModes no\nSubsystem sftp internal-sftp\n"
    )
    policy = {
        "nodes": {"example": {
            "account": account, "registrationKey": public("node"),
            "hostKey": public("host"), "forwardPort": 44001,
        }},
        "operators": {
            "alice": {"publicKeys": [public("operator")]},
            "bob": {"publicKeys": [public("denied")]},
        },
        "groups": {"example-access": {"nodes": ["example"], "operators": ["alice"]}},
    }
    policy["groups"]["maintenance"] = {"nodes": [], "operators":["bob"], "allowTemporary": True}
    (directory / "policy.json").write_text(json.dumps(policy))
    password = "throwaway-test-password"
    password_hash = subprocess.check_output(["htpasswd", "-nbB", "fixture", password], text=True).strip().split(":", 1)[1]
    config = {
        "listen": f"127.0.0.1:{jump_port}",
        "hostKeyPath": str(directory / "jump-host"),
        "targetKeyPath": str(directory / "target-login"),
        "policyPath": str(directory / "policy.json"),
        "auditPath": str(directory / "audit.jsonl"),
        "adminListen": f"127.0.0.1:{admin_port}",
        "apiKeysPath": str(directory / "keys.json"), "adminUser": "fixture", "adminPasswordHash": password_hash,
        "uiPath": str(directory),
    }
    (directory / "config.json").write_text(json.dumps(config))
    (directory / "known_hosts").write_text(f"[127.0.0.1]:{jump_port} {public('jump-host')}\n")
    processes = []

    def start(arguments, log):
        with (directory / log).open("w") as output:
            processes.append(subprocess.Popen(arguments, stdout=output, stderr=output))

    def ssh(binary, key, *arguments):
        return [
            binary, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", f"UserKnownHostsFile={directory}/known_hosts", "-i", str(directory / key),
            "-P" if binary == "scp" else "-p", str(jump_port), *arguments,
        ]

    def admin(path, **kwargs):
        headers = kwargs.pop("headers", {})
        headers["Authorization"] = "Basic " + base64.b64encode(f"fixture:{password}".encode()).decode()
        request = urllib.request.Request(f"http://127.0.0.1:{admin_port}{path}", headers=headers, **kwargs)
        return urllib.request.urlopen(request, timeout=5)

    def enroll(token, identity):
        data = urllib.parse.urlencode({
            "account": account, "registrationKey": public(identity), "hostKey": public("host"),
        }).encode()
        request = urllib.request.Request(
            f"http://127.0.0.1:{admin_port}/api/enroll", data=data,
            headers={"Authorization": f"Bearer {token}"},
        )
        return urllib.request.urlopen(request, timeout=5)

    destination = "example@127.0.0.1"
    try:
        start([shutil.which("sshd") or "/usr/sbin/sshd", "-D", "-e", "-f", sshd_config], "sshd.log")
        until(lambda: listening(target_port))
        start([binary, "-config", directory / "config.json"], "jump.log")
        until(lambda: listening(jump_port))
        start(ssh("ssh", "node", "-N", "-o", "ExitOnForwardFailure=yes", "-R",
                  f"127.0.0.1:44001:127.0.0.1:{target_port}", destination), "node.log")
        until(lambda: '"node online"' in (directory / "audit.jsonl").read_text())
        assert subprocess.check_output(ssh("ssh", "operator", destination, "printf fixture"), timeout=5) == b"fixture"
        terminal = subprocess.run(
            ssh("ssh", "operator", "-tt", destination),
            input=b"echo interactive-fixture; exit\r",
            stdout=subprocess.PIPE, check=True, timeout=5,
        )
        assert b"interactive-fixture" in terminal.stdout
        if Path("/bin/bash").exists():
            import select
            tty = subprocess.Popen(ssh("ssh", "operator", "-tt", destination),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   env=dict(os.environ, TERM="xterm"))
            processes.append(tty)
            def enter(data):
                tty.stdin.write(data+b"\r")
                tty.stdin.flush()
                output=b""
                while not output.endswith(b"jump-test> ") and not output.endswith(b"jump-test> \x1b[?2004h"):
                    assert select.select([tty.stdout],[],[],5)[0],output[-100:]
                    chunk=os.read(tty.stdout.fileno(),4096)
                    assert chunk
                    output+=chunk
                return output
            enter(b"exec env HISTFILE=/dev/null PS1='jump-test> ' /bin/bash --noprofile --norc -i")
            assert b"edited" in enter(b"echo editeX\x7fd")
            assert b"pasted" in enter(b"echo pasted")
            assert b"pasted" in enter(b"\x1b[A")
            assert b"cursor" in enter(b"echo cursr\x1b[Do")
            tty.communicate(b"exit\r",timeout=5)
            def interactive_logged():
                entries=[json.loads(line) for line in (directory/"audit.jsonl").read_text().splitlines()]
                submitted=[e.get("command") for e in entries if e["msg"]=="terminal line submitted"]
                return "echo edited" in submitted and submitted.count("echo pasted")==2 and "echo cursor" in submitted
            until(interactive_logged)
        assert subprocess.run(ssh("ssh", "denied", destination, "true"), timeout=5).returncode == 255
        (directory / "input").write_bytes(b"fixture")
        remote_file = f"{destination}:{directory}/uploaded"
        subprocess.run(ssh("scp", "operator", str(directory / "input"), remote_file), check=True, timeout=5)
        subprocess.run(ssh("scp", "operator", remote_file, str(directory / "output")), check=True, timeout=5)
        assert (directory / "output").read_bytes() == b"fixture"
        assert "SSH 跳板" in admin("/").read().decode()
        with admin("/api/policy") as current:
            state = json.load(current)
            policy = state["policy"]
            def lookup(section, name):
                return next(k for k,v in policy[section].items() if v["name"] == name)
            example = lookup("nodes","example")
            alice = lookup("operators","alice")
            bob = lookup("operators","bob")
            maintenance = lookup("groups","maintenance")
            group = lookup("groups","example-access")
            assert state["online"] == {example: True}
            revision = current.headers["ETag"]
        assert not (directory/"audit.jsonl.media").exists()
        policy["groups"][group]["replay"] = True
        policy["groups"][group]["operators"] = [bob]
        policy["groups"][group]["name"] = "renamed"
        policy["nodes"][example]["name"] = "new-host"
        policy["operators"][bob]["name"] = "Robert"
        headers = {"Content-Type": "application/json", "If-Match": revision}
        data = json.dumps(policy).encode()
        with admin("/api/policy", method="PUT", headers=headers, data=data) as saved:
            assert saved.status == 204
        try:
            admin("/api/policy", method="PUT", headers=headers, data=data)
        except urllib.error.HTTPError as error:
            assert error.code == 412
        else:
            raise AssertionError("stale policy write accepted")
        assert subprocess.check_output(ssh("ssh","denied","new-host@127.0.0.1","printf ok"),timeout=5)==b"ok"
        assert subprocess.run(ssh("ssh", "operator", destination, "true"), timeout=5).returncode == 255
        assert subprocess.run(ssh("ssh", "denied", "new-host@127.0.0.1", "true"), timeout=5).returncode == 0
        assert b"replay-fixture" in subprocess.check_output(
            ssh("ssh","denied","-tt","new-host@127.0.0.1","printf replay-fixture"),timeout=5)
        def recordings():
            return [e for e in map(json.loads,(directory/"audit.jsonl").read_text().splitlines())
                    if e["msg"]=="terminal replay saved"]
        until(recordings)
        replay=recordings()[0]["replayID"]
        with admin("/api/media/cast/"+replay) as result:
            cast=list(map(json.loads,result.read().splitlines()))
            assert cast[0]["version"]==2 and all(event[1] in ["o","r"] for event in cast[1:])
            assert "replay-fixture" in "".join(event[2] for event in cast[1:])
        assert b"replay-fixture" not in (directory/"audit.jsonl.media"/(replay+".cast")).read_bytes()
        with admin("/api/invitations/enrolled", method="POST", headers={"X-Jump-Request": "enroll"}) as invite:
            token = invite.read().decode().strip()
        with enroll(token, "invited") as registered:
            fields = registered.read().decode().splitlines()
            assert fields[:3] == ["enrolled", str(jump_port), "44001"]
            assert fields[3].split()[:2] == public("jump-host").split()[:2]
            assert fields[4].split()[:2] == public("target-login").split()[:2]
        with enroll(token, "invited") as retry:
            assert retry.read().decode().splitlines() == fields
        try:
            enroll(token, "node")
        except urllib.error.HTTPError as error:
            assert error.code == 409
        else:
            raise AssertionError("invitation re-used with a different key")
        start(ssh("ssh", "invited", "-N", "-o", "ExitOnForwardFailure=yes", "-R",
                  f"127.0.0.1:44001:127.0.0.1:{target_port}", "enrolled@127.0.0.1"), "enrolled.log")
        def enrolled_online():
            with admin("/api/policy") as current:
                state=json.load(current)
                return any(v["name"]=="enrolled" and state["online"].get(k) for k,v in state["policy"]["nodes"].items())
        until(enrolled_online)
        assert subprocess.run(ssh("ssh", "denied", "enrolled@127.0.0.1", "true"), timeout=5).returncode == 255
        with urllib.request.urlopen(f"http://127.0.0.1:{admin_port}/register.sh", timeout=5) as asset:
            script = asset.read()
            assert script.startswith(b"#!/bin/sh") and b"__JUMP_" not in script
        verify_installer(directory, admin_port, script, public("target-login"))
        with admin("/api/policy") as response:
            registered = json.load(response)["policy"]
            installed=next(k for k,v in registered["nodes"].items() if v["name"]=="installed")
            assert registered["nodes"][installed]["account"] == account
            assert all(installed not in group["nodes"] for group in registered["groups"].values())
        # Run two background tunnels on one machine against a real sshd.
        tools = directory / "installer-tools"
        home = directory / "installer-home"
        if not shutil.which("flock"):
            lock = tools / "flock"
            lock.write_text(f"#!{sys.executable}\nimport fcntl\nfcntl.flock(9,fcntl.LOCK_EX)\n")
            lock.chmod(0o700)
        env = dict(os.environ, HOME=str(home), PATH=f'{tools}:{os.environ["PATH"]}',
                   JUMP_SSHD_PORT=str(target_port), JUMP_SSHD_HOST_KEY_FILE=str(directory / "host.pub"))
        args = ["sh", directory / "register.sh"]
        assert subprocess.run([*args,group],env=env,timeout=5).returncode != 0

        def snapshot():
            with admin("/api/policy") as response:
                return json.load(response)

        def temporary():
            result = subprocess.run([*args,maintenance],env=env,capture_output=True,text=True,check=True,timeout=5)
            alias = result.stdout.split()[-1].split("@")[0]
            assert len(alias) == 12 and alias.isalnum(), alias
            assert not result.stderr and result.stdout==f"ssh -p {jump_port} {alias}@127.0.0.1\n"
            assert snapshot()["online"].get(alias)
            return alias

        # Enrollment succeeds but jump refuses a different reverse port.
        broken = (directory / "register.sh").read_text().replace("127.0.0.1:$forward_port:", "127.0.0.1:1:")
        failed = subprocess.run(["sh","-s","--",maintenance],input=broken,env=env,capture_output=True,text=True,timeout=5)
        assert failed.returncode and not failed.stdout
        assert not list((home / ".ssh").glob(".jump.*"))
        assert "jump-temp-" not in (home / ".ssh/authorized_keys").read_text()
        assert not snapshot()["temporary"]  # enrolled but forwarding was refused
        first = temporary()
        first_socket = next((home / ".ssh").glob(".jump.*/control"))
        lost = temporary()
        lost_socket = next(path for path in (home / ".ssh").glob(".jump.*/control") if path!=first_socket)
        with admin("/api/policy") as response:
            version=response.headers["X-Jump-Tunnels"]
        def watch():
            with admin("/api/policy?live=1&watch="+version) as response:
                assert response.headers["X-Jump-Tunnels"]!=version
                assert lost not in json.load(response)["temporary"]
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending=worker.submit(watch)
            subprocess.run(["ssh","-F","/dev/null","-S","./control","-O","exit","127.0.0.1"],
                           cwd=lost_socket.parent,check=True,timeout=5)
            pending.result(timeout=2)
        until(lambda: lost not in snapshot()["online"])
        for route in ("/api/policy","/api/policy?live=1"):
            with admin(route) as response:
                state=json.load(response)
                assert lost not in state["temporary"] and first in state["temporary"]
        assert subprocess.run(ssh("ssh","denied",lost+"@127.0.0.1","true"), timeout=5).returncode==255
        second = temporary()
        state = snapshot()
        assert first != second and first not in state["policy"]["nodes"]
        assert state["temporary"][first]["groupId"] == maintenance
        for name in [first,second]:
            address = name+"@127.0.0.1"
            assert subprocess.check_output(ssh("ssh","denied",address,"printf ok"),timeout=5)==b"ok"
            assert subprocess.run(ssh("ssh","operator",address,"true"),timeout=5).returncode==255
        if os.getenv("JUMP_TEST_EXPIRY"):
            idle = temporary()
            address=first+"@127.0.0.1"
            active=[subprocess.Popen(ssh("ssh","denied",address,"cat"),stdin=subprocess.PIPE) for _ in range(2)]
            processes.extend(active)
            until(lambda:snapshot()["temporary"][first]["sessions"]==2)
            with admin("/api/policy?live=1") as response:
                live=json.load(response)
                assert "policy" not in live and live["active"][first][bob]==2
            with admin(f"/api/audit?page=1&category=session&nodeID={first}&userID={bob}") as response:
                matches = [json.loads(line) for line in json.load(response)["lines"]]
                assert len(matches)>=2
                assert all(item["nodeID"]==first and item["operatorID"]==bob and item["temporary"] for item in matches)
            active[0].communicate(timeout=5)
            until(lambda:idle not in snapshot()["temporary"])
            assert snapshot()["active"][first][bob]==1
            assert snapshot()["temporary"][first]["sessions"]==1
            active[1].communicate(timeout=5)
            until(lambda:snapshot()["temporary"][first].get("expiresAt"))
            assert snapshot()["online"][first]
            until(lambda:first not in snapshot()["temporary"])
            first = temporary()
            second = temporary()
        # Revoking one tunnel must leave the other online.
        with admin("/api/temporary/"+first, method="DELETE",headers={"X-Jump-Request":"revoke"}):
            pass
        assert snapshot()["online"][second]
        with admin("/api/temporary/"+second, method="DELETE",headers={"X-Jump-Request":"revoke"}):
            pass
        assert second not in snapshot()["temporary"]
        until(lambda: not list((home / ".ssh").glob(".jump.*")))
        assert "jump-temp-" not in (home / ".ssh/authorized_keys").read_text()
        if os.getenv("JUMP_TEST_EXPIRY"):
            until(lambda: first not in snapshot()["temporary"])
        print("Concurrent temporary enrollment, group access, disconnect, revocation and cleanup passed.")
        with admin("/api/keys") as response:
            assert json.load(response) == []
        headers = {"X-Jump-Request": "keys", "Content-Type": "application/json"}
        body = json.dumps({"name": "fixture", "scopes": ["read"]}).encode()
        with admin("/api/keys", method="POST", headers=headers, data=body) as response:
            issued = json.load(response)
        key_path="/api/keys/"+issued["id"]
        assert issued["token"] not in (directory / "keys.json").read_text()
        with admin("/api/keys") as response:
            listing=json.load(response)[0]
            assert listing["recoverable"] and "token" not in listing and "sealed" not in listing
        with admin(key_path,method="PUT",headers=headers,data=json.dumps({"name":"Updated","scopes":["audit"]}).encode()):
            pass
        with admin(key_path+"/reveal",method="POST",headers=headers) as response:
            assert json.load(response)["token"]==issued["token"]
        for route,expected in [("policy",403),("audit?page=1",200)]:
            req=urllib.request.Request(f"http://127.0.0.1:{admin_port}/api/"+route,
                headers={"Authorization":"Bearer "+issued["token"]})
            try:
                with urllib.request.urlopen(req,timeout=5) as response:
                    assert response.status==expected
            except urllib.error.HTTPError as error:
                assert error.code==expected
        assert issued["token"] not in (directory / "audit.jsonl").read_text()
        with admin("/api/audit?page=1&category=session&search=printf%20fixture") as response:
            result=json.load(response)
            assert result["total"]==1
            opened=json.loads(result["lines"][0])
            assert opened["msg"]=="session opened"
            connection=opened["connection"]
            assert result["sessions"][connection]["commands"]==1
        with admin("/api/audit?page=1&connection="+connection) as response:
            entries=[json.loads(line) for line in json.load(response)["lines"]]
            assert entries[0]["msg"]=="session opened" and entries[-1]["msg"]=="session closed"
            assert any(e.get("command")=="printf fixture" for e in entries)
        for category,message in [("file","file transfer"),("management","API key revealed")]:
            with admin("/api/audit?page=1&category="+category) as response:
                events=json.load(response)["events"]
                assert message in events and "session opened" not in events
        with admin("/api/keys/" + issued["id"], method="DELETE", headers=headers):
            pass
        with admin("/api/keys") as response:
            assert json.load(response) == []
        query = urllib.parse.urlencode({"page": 1, "user": "alice", "node": "example",
                                        "event": "command requested", "from": 1,
                                        "until": int(time.time() * 1000) + 1000})
        with admin("/api/audit?" + query) as response:
            matches = json.load(response)
            assert matches["total"] == 1
            assert json.loads(matches["lines"][0])["command"] == "printf fixture"
        with admin("/api/activity") as response:
            activity = json.load(response)
            assert activity["operators"][alice]["node"] == example
            assert activity["nodes"][example]["ip"] == "127.0.0.1"
        audit = [json.loads(line) for line in admin("/api/audit").read().splitlines()]
        assert any(entry.get("uploadBytes") == 7 and entry.get("outcome") == "success" for entry in audit)
        assert any(entry.get("downloadBytes") == 7 and entry.get("outcome") == "success" for entry in audit)
        assert any(entry.get("command") == "printf fixture" for entry in audit)
        assert any(entry.get("command") == "echo interactive-fixture; exit" for entry in audit)
        assert any(entry.get("msg") == "policy changed" for entry in audit)
        for suffix in ("one","two"):
            output=subprocess.check_output(ssh("ssh","denied","new-host@127.0.0.1","printf batch-"+suffix),timeout=5)
            assert output.decode()=="batch-"+suffix
        def merged():
            with admin("/api/audit?page=1&category=session&merge=1&search=batch-") as response:
                result=json.load(response)
                return result if result["total"]==1 and len(next(iter(result["sessions"].values())).get("connections",[]))==2 else None
        until(merged)
        ids=next(iter(merged()["sessions"].values()))["connections"]
        with admin("/api/audit?page=1&"+urllib.parse.urlencode({"connection":ids},doseq=True)) as response:
            events=[json.loads(line) for line in json.load(response)["lines"]]
            assert [e["command"] for e in events if e.get("command")]==["printf batch-one","printf batch-two"]
        def call(auth,path,method="GET",body=None,status=200,etag=None):
            headers={"Authorization":auth,"Content-Type":"application/json","X-Jump-Request":"accounts"}
            if etag:
                headers["If-Match"]=etag
            req=urllib.request.Request(f"http://127.0.0.1:{admin_port}/api/"+path,method=method,headers=headers,
                                       data=json.dumps(body).encode() if body is not None else None)
            try:
                result=urllib.request.urlopen(req,timeout=6)
            except urllib.error.HTTPError as error:
                result=error
            with result:
                assert result.status==status,(path,result.status,result.read()[:200])
                if status==200:
                    return json.load(result)

        def basic(user,secret):
            return "Basic "+base64.b64encode(f"{user}:{secret}".encode()).decode()
        with admin("/api/keys", method="POST", headers=headers, data=json.dumps(
                {"name":"automation","scopes":["admin","read","write"]}).encode()) as response:
            automation="Bearer "+json.load(response)["token"]
        group_id=call(automation,"groups","POST",{"name":"Support","allowTemporary":True})["id"]
        assert len(group_id)==12
        command=call(automation,"register-command?groupId="+group_id)["command"]
        assert command.endswith("sh -s -- '"+group_id+"'")
        user=basic("manager","example-test-password")
        call(automation,"accounts","POST",{"name":"manager","password":"example-test-password","groups":[group_id]},204)
        account_id=next(iter(call(automation,"accounts")))
        assert len(account_id)==12 and not call(user,"me")["admin"]
        assert set(call(user,"groups"))=={group_id}
        assert not call(user,"policy")["online"]
        for path in ["keys","accounts","audit","register-command?groupId="+maintenance]:
            call(user,path,status=403)
        call(user,"media/cast/"+replay,status=403)
        call(user,"groups","POST",{"name":"forbidden"},403)
        call(user,"groups?id="+group_id,"PUT",{"name":"Support","nodes":[example]},403)
        person=call(user,"operators","POST",{"name":"Test","groups":[group_id]})["id"]
        call(user,"groups?id="+group_id,"PUT",{"name":"Updated","operators":[person],"allowTemporary":True})
        assert call(user,"register-command?groupId="+group_id)["command"]==command
        call(user,"password","PUT",{"password":"another-test-password"},204)
        call(user,"me",status=401)
        user=basic("manager","another-test-password")
        assert call(user,"me")["id"]==account_id
        call(automation,"accounts/"+account_id,"PUT",{"groups":[]},204)
        assert not call(user,"groups")
        call(automation,"accounts/"+account_id,"DELETE",status=204)
        call(user,"me",status=401)
        call(automation,"groups?id="+group_id,"DELETE")
        call(basic("fixture",password),"password","PUT",{"password":"replacement-test-password"},204)
        call(basic("fixture",password),"me",status=401)
        assert call(basic("fixture","replacement-test-password"),"me")["admin"]
        processes[1].terminate()
        processes[1].wait(timeout=5)
        start([binary,"-config",directory/"config.json"],"restart.log")
        until(lambda:listening(jump_port))
        password="replacement-test-password"
        assert snapshot()["policy"]["nodes"][example]["name"]=="new-host"
        start(ssh("ssh","node","-N","-o","ExitOnForwardFailure=yes","-R",
                  f"127.0.0.1:44001:127.0.0.1:{target_port}",destination),"reconnect.log")
        until(lambda:snapshot()["online"].get(example))
        assert subprocess.check_output(ssh("ssh","denied","new-host@127.0.0.1","printf ok"),timeout=5)==b"ok"
        print("Account isolation, password changes, delegation, stable IDs and API automation passed.")
        print("OpenSSH registration, enrollment, default denial, live group changes, interactive commands, exec, SCP and audit passed.")
    except Exception:
        for name in ("sshd.log", "node.log", "jump.log"):
            path = directory / name
            if path.exists():
                print(f"{name}\n{path.read_text()}")
        raise
    finally:
        for process in reversed(processes):
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="jump-openssh-") as temporary:
        integration(Path(temporary))
