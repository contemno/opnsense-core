<?php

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
 */

namespace OPNsense\Auth;

use OPNsense\Core\Config;

/**
 * WebAuthn ceremony helper, wraps the vendored lbuchs/WebAuthn library for use by
 * credential registration (user manager) and assertion verification (login).
 * @package OPNsense\Auth
 */
class WebAuthn
{
    /**
     * @var string|null relying party id (registrable domain), null when unavailable
     */
    private $rpId;

    /**
     * @var \lbuchs\WebAuthn\WebAuthn|null library handle
     */
    private $handle = null;

    /**
     * @param string|null $configuredRpId optional fixed relying party id from the authenticator settings
     */
    public function __construct($configuredRpId = null)
    {
        $this->rpId = self::rpId($configuredRpId);
    }

    /**
     * determine the relying party id for this request; WebAuthn scopes credentials to a
     * registrable domain, when the GUI is visited on an IP address passkeys can not be used.
     * @param string|null $configured optional fixed relying party id
     * @return string|null relying party id or null when not available
     */
    public static function rpId($configured = null)
    {
        $host = !empty($configured) ? $configured : self::requestHost();
        if (empty($host) || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        return strtolower($host);
    }

    /**
     * @return string|null http host of the current request without port
     */
    public static function requestHost()
    {
        $host = $_SERVER['HTTP_HOST'] ?? '';
        if (strpos($host, '[') !== false) {
            /* IPv6 literal, e.g. [::1]:8443 */
            $host = preg_replace('/^\[([^\]]+)\].*$/', '$1', $host);
        } elseif (strpos($host, ':') !== false) {
            $host = explode(':', $host)[0];
        }
        return $host !== '' ? $host : null;
    }

    /**
     * @return bool true when passkeys can be used for this request
     */
    public function isAvailable()
    {
        return $this->rpId !== null;
    }

    /**
     * @return \lbuchs\WebAuthn\WebAuthn lazy loaded library handle
     */
    private function instance()
    {
        if ($this->handle === null) {
            require_once 'webauthn/WebAuthn.php';
            $hostname = (string)Config::getInstance()->object()->system->hostname;
            $this->handle = new \lbuchs\WebAuthn\WebAuthn(
                sprintf('OPNsense (%s)', $hostname),
                $this->rpId,
                ['none'], /* no attestation requested nor validated */
                true      /* base64url encode binary data in json output */
            );
        }
        return $this->handle;
    }

    /**
     * start a credential registration ceremony
     * @param string $uid user uid, used as (stable) user handle
     * @param string $username visible user name
     * @param array $excludeIds base64url encoded credential ids already registered for this user
     * @return array|null [args => object for navigator.credentials.create, challenge => base64]
     */
    public function registerBegin($uid, $username, $excludeIds = [])
    {
        if (!$this->isAvailable()) {
            return null;
        }
        $exclude = [];
        foreach ($excludeIds as $id) {
            $exclude[] = self::base64urlDecode($id);
        }
        $args = $this->instance()->getCreateArgs(
            (string)$uid,
            $username,
            $username,
            60,
            'preferred', /* resident key, allows both usernameless and second factor use */
            'preferred',
            null,
            $exclude
        );
        return [
            'args' => $args,
            'challenge' => base64_encode($this->instance()->getChallenge()->getBinaryString())
        ];
    }

    /**
     * finish a credential registration ceremony
     * @param string $clientDataJSON base64url encoded client data from the browser
     * @param string $attestationObject base64url encoded attestation object from the browser
     * @param string $challenge base64 encoded challenge issued by registerBegin()
     * @return array|null [id => base64url credential id, pk => PEM public key, cnt => int] or null
     */
    public function registerFinish($clientDataJSON, $attestationObject, $challenge)
    {
        if (!$this->isAvailable()) {
            return null;
        }
        try {
            $data = $this->instance()->processCreate(
                self::base64urlDecode($clientDataJSON),
                self::base64urlDecode($attestationObject),
                base64_decode($challenge)
            );
        } catch (\Throwable $e) {
            syslog(LOG_NOTICE, sprintf("webauthn registration failed: %s", $e->getMessage()));
            return null;
        }
        return [
            'id' => self::base64urlEncode($data->credentialId),
            'pk' => $data->credentialPublicKey,
            'cnt' => (int)$data->signatureCounter
        ];
    }

    /**
     * start an assertion (login) ceremony
     * @param array $credentialIds base64url encoded credential ids, empty for discoverable credentials
     * @param bool $requireUserVerification require user verification (passwordless)
     * @return array|null [args => object for navigator.credentials.get, challenge => base64]
     */
    public function assertBegin($credentialIds = [], $requireUserVerification = false)
    {
        if (!$this->isAvailable()) {
            return null;
        }
        $ids = [];
        foreach ($credentialIds as $id) {
            $ids[] = self::base64urlDecode($id);
        }
        $args = $this->instance()->getGetArgs(
            $ids,
            60,
            true,
            true,
            true,
            true,
            true,
            $requireUserVerification
        );
        return [
            'args' => $args,
            'challenge' => base64_encode($this->instance()->getChallenge()->getBinaryString())
        ];
    }

    /**
     * finish an assertion ceremony
     * @param array $response decoded json response from the browser, binary fields base64url encoded
     * @param string $challenge base64 encoded challenge issued by assertBegin()
     * @param array $credential stored credential record (id, pk, cnt)
     * @param bool $requireUserVerification require user verification (passwordless)
     * @return int|null new signature counter on success, null on failure
     */
    public function assertFinish($response, $challenge, $credential, $requireUserVerification = false)
    {
        if (!$this->isAvailable() || !is_array($response) || empty($response['response'])) {
            return null;
        }
        try {
            $this->instance()->processGet(
                self::base64urlDecode($response['response']['clientDataJSON'] ?? ''),
                self::base64urlDecode($response['response']['authenticatorData'] ?? ''),
                self::base64urlDecode($response['response']['signature'] ?? ''),
                base64_decode($credential['pk']),
                base64_decode($challenge),
                (int)($credential['cnt'] ?? 0),
                $requireUserVerification
            );
        } catch (\Throwable $e) {
            syslog(LOG_WARNING, sprintf(
                "webauthn assertion failed for credential %s: %s",
                $credential['id'] ?? '-',
                $e->getMessage()
            ));
            return null;
        }
        return (int)($this->instance()->getSignatureCounter() ?? 0);
    }

    /**
     * @param string $data binary data
     * @return string base64url encoded data (rfc 4648)
     */
    public static function base64urlEncode($data)
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * @param string $data base64url encoded data
     * @return string binary data
     */
    public static function base64urlDecode($data)
    {
        return base64_decode(strtr((string)$data, '-_', '+/'));
    }
}
