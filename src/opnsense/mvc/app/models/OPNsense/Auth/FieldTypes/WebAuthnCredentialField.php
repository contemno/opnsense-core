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

namespace OPNsense\Auth\FieldTypes;

use OPNsense\Base\FieldTypes\BaseField;

/**
 * WebAuthn (passkey) credential store, one json encoded credential per line containing:
 *   id      base64url encoded credential id
 *   pk      base64 encoded PEM public key
 *   cnt     last known signature counter
 *   label   user provided description
 *   created creation timestamp
 */
class WebAuthnCredentialField extends BaseField
{
    protected $internalIsContainer = false;

    /**
     * Always return blank
     * @return string
     */
    public function __toString()
    {
        return "";
    }

    /**
     * {@inheritdoc}
     */
    public function setValue($value)
    {
        if (!empty($value)) {
            /* update only */
            return parent::setValue($value);
        }
    }

    /**
     * @return array list of decoded credential records
     */
    private function records()
    {
        $result = [];
        foreach (array_filter(explode("\n", (string)$this->internalValue)) as $line) {
            $record = json_decode($line, true);
            if (is_array($record) && !empty($record['id'])) {
                $result[] = $record;
            }
        }
        return $result;
    }

    /**
     * @param array $records credential records to persist
     */
    private function setRecords($records)
    {
        $lines = [];
        foreach ($records as $record) {
            $lines[] = json_encode($record);
        }
        $this->internalValue = implode("\n", $lines);
    }

    /**
     * fetch full credential record including key material
     * @param string $id base64url encoded credential id
     * @return array|null credential record
     */
    public function get(string $id)
    {
        foreach ($this->records() as $record) {
            if ($record['id'] === $id) {
                return $record;
            }
        }
        return null;
    }

    /**
     * @return array list of credentials (without key material)
     */
    public function all()
    {
        $result = [];
        foreach ($this->records() as $record) {
            $result[] = [
                'id' => $record['id'],
                'label' => $record['label'] ?? '',
                'created' => $record['created'] ?? null
            ];
        }
        return $result;
    }

    /**
     * register a new credential
     * @param string $id base64url encoded credential id
     * @param string $publicKeyPem PEM formatted public key
     * @param int $signCount signature counter as reported at registration
     * @param string $label user provided description
     * @return bool false when the credential id is already registered
     */
    public function add(string $id, string $publicKeyPem, int $signCount, string $label)
    {
        if ($this->get($id) !== null) {
            return false;
        }
        $records = $this->records();
        $records[] = [
            'id' => $id,
            'pk' => base64_encode($publicKeyPem),
            'cnt' => $signCount,
            'label' => $label,
            'created' => time()
        ];
        $this->setRecords($records);
        return true;
    }

    /**
     * remove credential
     * @param string $id base64url encoded credential id
     * @return bool credential found
     */
    public function del(string $id)
    {
        $found = false;
        $records = [];
        foreach ($this->records() as $record) {
            if ($record['id'] === $id) {
                $found = true;
            } else {
                $records[] = $record;
            }
        }
        $this->setRecords($records);
        return $found;
    }

    /**
     * update the signature counter of a credential
     * @param string $id base64url encoded credential id
     * @param int $signCount new signature counter value
     * @return bool credential found
     */
    public function setSignCount(string $id, int $signCount)
    {
        $found = false;
        $records = $this->records();
        foreach ($records as &$record) {
            if ($record['id'] === $id) {
                $record['cnt'] = $signCount;
                $found = true;
            }
        }
        if ($found) {
            $this->setRecords($records);
        }
        return $found;
    }
}
