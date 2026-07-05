/*
 * Copyright (C) 2026 Deciso B.V.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * WebAuthn (passkey) browser helpers, used by the login page and credential
 * registration in the user manager. The server serializes binary fields
 * (challenge, credential ids) base64url encoded, these helpers convert between
 * that representation and the ArrayBuffers navigator.credentials expects.
 */

/**
 * @param data base64url encoded string
 * @return ArrayBuffer decoded data
 */
function webauthnB64urlDecode(data)
{
    const binary = window.atob(data.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

/**
 * @param data ArrayBuffer
 * @return string base64url encoded data
 */
function webauthnB64urlEncode(data)
{
    const bytes = new Uint8Array(data);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * @return bool true when this browser can perform WebAuthn ceremonies
 */
function webauthnSupported()
{
    return window.isSecureContext && !!window.PublicKeyCredential;
}

/**
 * convert server supplied arguments for navigator.credentials.create()
 * @param args object as returned by the server (binary fields base64url encoded)
 * @return object credential creation options
 */
function webauthnPrepareCreateOptions(args)
{
    args.publicKey.challenge = webauthnB64urlDecode(args.publicKey.challenge);
    args.publicKey.user.id = webauthnB64urlDecode(args.publicKey.user.id);
    (args.publicKey.excludeCredentials || []).forEach(function (cred) {
        cred.id = webauthnB64urlDecode(cred.id);
    });
    return args;
}

/**
 * convert server supplied arguments for navigator.credentials.get()
 * @param args object as returned by the server (binary fields base64url encoded)
 * @return object credential request options
 */
function webauthnPrepareGetOptions(args)
{
    args.publicKey.challenge = webauthnB64urlDecode(args.publicKey.challenge);
    (args.publicKey.allowCredentials || []).forEach(function (cred) {
        cred.id = webauthnB64urlDecode(cred.id);
    });
    return args;
}

/**
 * serialize a registration (create) result for the server
 * @param credential PublicKeyCredential returned by navigator.credentials.create()
 * @return string json encoded response, binary fields base64url encoded
 */
function webauthnPackAttestation(credential)
{
    return JSON.stringify({
        id: credential.id,
        rawId: webauthnB64urlEncode(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: webauthnB64urlEncode(credential.response.clientDataJSON),
            attestationObject: webauthnB64urlEncode(credential.response.attestationObject)
        }
    });
}

/**
 * serialize an authentication (get) result for the server
 * @param credential PublicKeyCredential returned by navigator.credentials.get()
 * @return string json encoded response, binary fields base64url encoded
 */
function webauthnPackAssertion(credential)
{
    return JSON.stringify({
        id: credential.id,
        rawId: webauthnB64urlEncode(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: webauthnB64urlEncode(credential.response.clientDataJSON),
            authenticatorData: webauthnB64urlEncode(credential.response.authenticatorData),
            signature: webauthnB64urlEncode(credential.response.signature),
            userHandle: credential.response.userHandle
                ? webauthnB64urlEncode(credential.response.userHandle) : null
        }
    });
}
