"""Use actual dependency implementations with synthetic keys and local sockets."""
import base64
import io
import re
import socket
import threading

import paramiko
import pytest
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa


def test_wheel_has_patched_openssl():
    text=backend.openssl_version_text()
    match=re.match(r'^OpenSSL 4\.1\.(\d+) ',text)
    assert match and int(match.group(1))>=1, text


@pytest.mark.parametrize('kind,generate',[
    (paramiko.RSAKey,lambda:rsa.generate_private_key(public_exponent=65537,key_size=2048)),
    (paramiko.ECDSAKey,lambda:ec.generate_private_key(ec.SECP256R1())),
    (paramiko.Ed25519Key,ed25519.Ed25519PrivateKey.generate),
])
def test_real_encrypted_ssh_private_key_and_signatures(kind,generate):
    generated=generate()
    public_blob=generated.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                    serialization.PublicFormat.OpenSSH)
    data=generated.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,
                                  serialization.BestAvailableEncryption(b'synthetic-passphrase'))
    key=kind.from_private_key(io.StringIO(data.decode()),password='synthetic-passphrase')
    payload=b'synthetic-message'
    signature=key.sign_ssh_data(payload)
    if kind is paramiko.RSAKey:
        assert paramiko.Message(signature.asbytes()).get_text()=='rsa-sha2-512'
        with pytest.raises((KeyError,ValueError,paramiko.SSHException)):
            key.sign_ssh_data(payload,algorithm='ssh-rsa')
    # Paramiko Ed25519 separates signing and verification key instances.
    # Independently derive the public blob from the original synthetic key.
    verifier=kind(data=base64.b64decode(public_blob.split()[1], validate=True))
    assert key.can_sign() and not verifier.can_sign()
    assert verifier.asbytes()==key.asbytes()
    assert verifier.verify_ssh_sig(payload,paramiko.Message(signature.asbytes()))
    assert not verifier.verify_ssh_sig(b'changed',paramiko.Message(signature.asbytes()))


def test_real_ssh_transport_password_and_pinned_key():
    class Server(paramiko.ServerInterface):
        def get_allowed_auths(self,username):return 'password'
        def check_auth_password(self,username,password):
            return paramiko.AUTH_SUCCESSFUL if (username,password)==('synthetic','synthetic-password') else paramiko.AUTH_FAILED
    left,right=socket.socketpair()
    server=paramiko.Transport(left)
    client=paramiko.SSHClient()
    try:
        key=paramiko.RSAKey.generate(2048)
        server.add_server_key(key)
        event=threading.Event()
        server.start_server(event=event,server=Server())
        client.get_host_keys().add('synthetic',key.get_name(),key)
        client.connect('synthetic',sock=right,username='synthetic',password='synthetic-password',
                       allow_agent=False,look_for_keys=False,timeout=5,banner_timeout=5,auth_timeout=5)
        assert client.get_transport().is_authenticated()
        assert client.get_transport().get_remote_server_key()==key
    finally:
        client.close()
        server.close()
        right.close()
        left.close()
