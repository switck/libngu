// One-shot ChaCha20-Poly1305 (RFC 8439), with the tag appended to the ciphertext.
#include "py/runtime.h"
#include "cifra/chacha20poly1305.h"

#define TAG_LEN 16

STATIC mp_obj_t chacha20poly1305(bool encrypt, size_t n_args, const mp_obj_t *args)
{
    mp_buffer_info_t key, nonce, data, aad;
    mp_get_buffer_raise(args[0], &key, MP_BUFFER_READ);
    mp_get_buffer_raise(args[1], &nonce, MP_BUFFER_READ);
    mp_get_buffer_raise(args[2], &data, MP_BUFFER_READ);
    mp_get_buffer_raise(n_args == 4 ? args[3] : mp_const_empty_bytes, &aad, MP_BUFFER_READ);

    if (key.len != 32 || nonce.len != 12) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid key or nonce length"));
    }
    // vstr_init_len reserves one extra byte.
    if (encrypt ? data.len >= SIZE_MAX - TAG_LEN : data.len < TAG_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid data length"));
    }

    vstr_t result;
    vstr_init_len(&result, encrypt ? data.len + TAG_LEN : data.len - TAG_LEN);
    uint8_t *out = (uint8_t *)result.buf;
    const uint8_t *in = data.buf;
    if (encrypt) {
        cf_chacha20poly1305_encrypt(key.buf, nonce.buf, aad.buf, aad.len,
                                    in, data.len, out, out + data.len);
    } else if (cf_chacha20poly1305_decrypt(key.buf, nonce.buf, aad.buf, aad.len,
                                           in, result.len, in + result.len, out)) {
        vstr_clear(&result);
        return mp_const_none;
    }
    return mp_obj_new_str_from_vstr(&mp_type_bytes, &result);
}

STATIC mp_obj_t encrypt(size_t n_args, const mp_obj_t *args)
{
    return chacha20poly1305(true, n_args, args);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(encrypt_obj, 3, 4, encrypt);

STATIC mp_obj_t decrypt(size_t n_args, const mp_obj_t *args)
{
    return chacha20poly1305(false, n_args, args);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(decrypt_obj, 3, 4, decrypt);

STATIC const mp_rom_map_elem_t globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_chacha20poly1305) },
    { MP_ROM_QSTR(MP_QSTR_encrypt), MP_ROM_PTR(&encrypt_obj) },
    { MP_ROM_QSTR(MP_QSTR_decrypt), MP_ROM_PTR(&decrypt_obj) },
};
STATIC MP_DEFINE_CONST_DICT(globals_dict, globals_table);

const mp_obj_module_t mp_module_chacha20poly1305 = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&globals_dict,
};
