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
 * WebAuthn (passkey) authenticator; local passwords combined with a WebAuthn assertion
 * as second factor, optionally allowing passwordless logins using discoverable credentials.
 *
 * The WebAuthn ceremony requires a browser round trip, which the generic
 * authenticate() contract can not deliver, the web login sequence (authgui.inc)
 * drives the ceremony through startSecondFactor()/verifyAssertion() instead.
 * @package OPNsense\Auth
 */
class LocalWebAuthn extends Local
{
    /**
     * @var string|null optional fixed relying party id
     */
    private $rpIdSetting = null;

    /**
     * @var bool offer passwordless (discoverable credential) logins
     */
    private $passwordlessEnabled = false;

    /**
     * type name in configuration
     * @return string
     */
    public static function getType()
    {
        return 'webauthn';
    }

    /**
     * user friendly description of this authenticator
     * @return string
     */
    public function getDescription()
    {
        return gettext("Local + WebAuthn (passkey)");
    }

    /**
     * set connector properties
     * @param array $config connection properties
     */
    public function setProperties($config)
    {
        parent::setProperties($config);
        if (!empty($config['webauthn_rpid'])) {
            $this->rpIdSetting = (string)$config['webauthn_rpid'];
        }
        if (!empty($config['webauthn_passwordless'])) {
            $this->passwordlessEnabled = true;
        }
    }

    /**
     * retrieve configuration options
     * @return array
     */
    public function getConfigurationOptions()
    {
        $fields = [];
        $fields["webauthn_rpid"] = [];
        $fields["webauthn_rpid"]["name"] = gettext("Relying party id");
        $fields["webauthn_rpid"]["type"] = "text";
        $fields["webauthn_rpid"]["default"] = null;
        $fields["webauthn_rpid"]["help"] = gettext(
            "Domain passkeys are bound to, defaults to the hostname used to visit this firewall." .
            " May be set to a parent domain (e.g. example.com) to share passkeys between multiple" .
            " hostnames. Passkeys are not available when browsing to an IP address."
        );
        $fields["webauthn_rpid"]["validate"] = function ($value) {
            if (!empty($value) && filter_var($value, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
                return array(gettext("Please enter a valid domain name"));
            } else {
                return [];
            }
        };
        $fields["webauthn_passwordless"] = [];
        $fields["webauthn_passwordless"]["name"] = gettext("Allow passwordless login");
        $fields["webauthn_passwordless"]["type"] = "checkbox";
        $fields["webauthn_passwordless"]["help"] = gettext(
            "Offer a \"Sign in with a passkey\" option on the login page, users authenticate" .
            " with a discoverable passkey (user verification required) instead of a password." .
            " Without this option a passkey is only used as second factor after password validation." .
            " Note: when another password based server is also selected for the GUI, a valid password" .
            " on that server still grants access without a passkey."
        );
        return $fields;
    }

    /**
     * @return bool true when passwordless logins are enabled on this server
     */
    public function isPasswordlessEnabled()
    {
        return $this->passwordlessEnabled;
    }

    /**
     * @return WebAuthn ceremony helper bound to this servers relying party id
     */
    public function webauthn()
    {
        return new WebAuthn($this->rpIdSetting);
    }

    /**
     * The WebAuthn ceremony can not complete within a single username/password
     * exchange, direct authentication attempts (e.g. non web services) always fail.
     * @param string $username username to authenticate
     * @param string $password user password
     * @return bool
     */
    protected function _authenticate($username, $password)
    {
        return false;
    }

    /**
     * validate the password and when correct start the assertion ceremony (step 2)
     * @param string $username username to authenticate
     * @param string $password user password
     * @return array|bool arguments for navigator.credentials.get + challenge or false
     */
    public function startSecondFactor($username, $password)
    {
        $userObject = $this->getUser($username);
        if ($userObject == null || !$this->userIsEnabled($userObject)) {
            return false;
        }
        if (!parent::_authenticate($username, $password)) {
            return false;
        }
        $user = (new User())->getUserByName((string)$userObject->name);
        if ($user == null) {
            return false;
        }
        $credentialIds = array_column($user->webauthn_credentials->all(), 'id');
        if (empty($credentialIds)) {
            /* no passkeys registered, without a second factor authentication can not succeed */
            return false;
        }
        $result = $this->webauthn()->assertBegin($credentialIds);
        return $result !== null ? $result : false;
    }

    /**
     * verify a second factor assertion (step 2 of the login sequence)
     * @param string $username username to authenticate
     * @param string $responseJson json encoded browser credential response
     * @param string $challenge base64 encoded challenge issued by startSecondFactor()
     * @return bool authentication status
     */
    public function verifyAssertion($username, $responseJson, $challenge)
    {
        $userObject = $this->getUser($username);
        if ($userObject == null || !$this->userIsEnabled($userObject)) {
            return false;
        }
        $response = json_decode((string)$responseJson, true);
        if (!is_array($response) || empty($response['rawId'])) {
            return false;
        }
        $user = (new User())->getUserByName((string)$userObject->name);
        if ($user == null) {
            return false;
        }
        $credential = $user->webauthn_credentials->get((string)$response['rawId']);
        if ($credential === null) {
            return false;
        }
        $signCount = $this->webauthn()->assertFinish($response, $challenge, $credential);
        if ($signCount === null) {
            return false;
        }
        $this->persistSignCount((string)$userObject->name, $credential, $signCount);
        return true;
    }

    /**
     * authenticate using a discoverable credential only (passwordless)
     * @param string $responseJson json encoded browser credential response
     * @param string $challenge base64 encoded challenge
     * @return string|bool authenticated username or false
     */
    public function authenticatePasswordless($responseJson, $challenge)
    {
        if (!$this->passwordlessEnabled) {
            return false;
        }
        $response = json_decode((string)$responseJson, true);
        if (!is_array($response) || empty($response['rawId'])) {
            return false;
        }
        $user = (new User())->getUserByWebAuthnCredentialId((string)$response['rawId']);
        if ($user == null) {
            return false;
        }
        $username = (string)$user->name;
        $userObject = $this->getUser($username);
        if ($userObject == null || !$this->userIsEnabled($userObject)) {
            return false;
        }
        if (!empty($response['response']['userHandle'])) {
            $userHandle = WebAuthn::base64urlDecode((string)$response['response']['userHandle']);
            if ($userHandle !== (string)$userObject->uid) {
                syslog(LOG_WARNING, sprintf(
                    "webauthn user handle mismatch for credential offered as user %s",
                    $username
                ));
                return false;
            }
        }
        $credential = $user->webauthn_credentials->get((string)$response['rawId']);
        if ($credential === null) {
            return false;
        }
        /* user verification substitutes the password factor */
        $signCount = $this->webauthn()->assertFinish($response, $challenge, $credential, true);
        if ($signCount === null) {
            return false;
        }
        $this->persistSignCount($username, $credential, $signCount);
        return $username;
    }

    /**
     * persist an increased signature counter, authenticators without a counter
     * (most platform passkeys) report zero which never triggers a config write.
     * @param string $username username owning the credential
     * @param array $credential stored credential record
     * @param int $signCount counter value reported by the authenticator
     */
    private function persistSignCount($username, $credential, $signCount)
    {
        if ($signCount > 0 && $signCount > (int)($credential['cnt'] ?? 0)) {
            Config::getInstance()->lock();
            $mdl = new User();
            $user = $mdl->getUserByName($username);
            if ($user != null && $user->webauthn_credentials->setSignCount($credential['id'], $signCount)) {
                $mdl->serializeToConfig(false, true);
                Config::getInstance()->save();
            } else {
                Config::getInstance()->unlock();
            }
        }
    }
}
