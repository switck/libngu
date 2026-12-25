import ngu
from ubinascii import unhexlify

if not hasattr(ngu, 'chacha20poly1305'):
    print('SKIP - test_chacha20poly1305: not compiled in')
else:
    # RFC 8439, section 2.8.2
    key = bytes(range(0x80, 0xa0))
    nonce = unhexlify('070000004041424344454647')
    aad = unhexlify('50515253c0c1c2c3c4c5c6c7')
    msg = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one "
           b"tip for the future, sunscreen would be it.")
    sealed = unhexlify(
        'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6'
        '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36'
        '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc'
        '3ff4def08e4b7a9de576d26586cec64b6116'
        '1ae10b594f09e26a7e902ecbd0600691')
    assert ngu.chacha20poly1305.encrypt(key, nonce, msg, aad) == sealed
    assert ngu.chacha20poly1305.decrypt(key, nonce, sealed, aad) == msg
    assert ngu.chacha20poly1305.decrypt(key, nonce, sealed, aad[:-1]) is None
    assert ngu.chacha20poly1305.decrypt(key, nonce, b'!' + sealed[1:], aad) is None
    assert ngu.chacha20poly1305.decrypt(key, nonce, sealed[:-1] + b'!', aad) is None

    # Empty plaintext, omitted AAD and a valid all-zero nonce.
    tag = unhexlify('4eb972c9a8fb3a1b382bb4d36f5ffad1')
    assert ngu.chacha20poly1305.encrypt(bytes(32), bytes(12), b'') == tag
    assert ngu.chacha20poly1305.decrypt(bytes(32), bytes(12), tag, b'') == b''

    for fn, k, n, data in (
        (ngu.chacha20poly1305.encrypt, key[:-1], nonce, msg),
        (ngu.chacha20poly1305.decrypt, key, nonce[:-1], sealed),
        (ngu.chacha20poly1305.decrypt, key, nonce, tag[:-1]),
    ):
        try:
            fn(k, n, data)
            assert False
        except ValueError:
            pass

    print('PASS - test_chacha20poly1305')
