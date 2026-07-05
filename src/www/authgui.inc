<?php

/*
 * Copyright (C) 2025 Deciso B.V.
 * Copyright (C) 2008 Shrew Soft Inc. <mgrooms@shrew.net>
 * Copyright (C) 2007-2008 Scott Ullrich <sullrich@gmail.com>
 * Copyright (C) 2005-2006 Bill Marquette <bill.marquette@gmail.com>
 * Copyright (C) 2006 Paul Taylor <paultaylor@winn-dixie.com>
 * Copyright (C) 2003-2006 Manuel Kasper <mk@neon1.net>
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

require_once("auth.inc");

$acl = new OPNsense\Core\ACL();
$priv_list = $acl->getPrivList();

function set_language()
{
    global $config, $userindex;

    $lang = 'en_US';

    if (!empty($config['system']['language'])) {
        $lang = $config['system']['language'];
    }

    if (
        !empty($_SESSION['Username']) && array_key_exists($_SESSION['Username'], $userindex) &&
        !empty($config['system']['user'][$userindex[$_SESSION['Username']]]['language'])
    ) {
        $lang = $config['system']['user'][$userindex[$_SESSION['Username']]]['language'];
    }

    $lang_encoding = $lang . '.UTF-8';

    putenv('LANG=' . $lang_encoding);
    putenv('LANGUAGE=' . $lang_encoding);
    putenv('LC_ALL=' . $lang_encoding);
    setlocale(LC_ALL, $lang_encoding);

    $textdomain = 'OPNsense';

    textdomain($textdomain);
    bindtextdomain($textdomain, '/usr/local/share/locale');
    bind_textdomain_codeset($textdomain, $lang_encoding);
}

/* DNS ReBinding attack prevention, return true when rebind detected*/
function check_security_dns_rebind()
{
    global $config;
    if (!isset($config['system']['webgui']['nodnsrebindcheck'])) {
        /* either an IPv6 address with or without an alternate port */
        if (strstr($_SERVER['HTTP_HOST'], "]")) {
            $http_host_port = explode("]", $_SERVER['HTTP_HOST']);
            /* v6 address has more parts, drop the last part */
            if (count($http_host_port) > 1) {
                array_pop($http_host_port);
                $http_host = str_replace(["[", "]"], "", implode(":", $http_host_port));
            } else {
                $http_host = str_replace(["[", "]"], "", implode(":", $http_host_port));
            }
        } else {
            $http_host = explode(":", $_SERVER['HTTP_HOST']);
            $http_host = $http_host[0];
        }
        $this_host = [
            $config['system']['hostname'] . "." . $config['system']['domain'],
            $config['system']['hostname'],
            "localhost"
        ];
        if (!empty($config['system']['webgui']['althostnames'])) {
            $this_host = array_merge($this_host, explode(" ", $config['system']['webgui']['althostnames']));
        }
        if (is_ipaddr($http_host) || in_array($_SERVER['SERVER_ADDR'], ["127.0.0.1", "::1"])) {
            return false;
        } elseif (in_array(strtolower($http_host), array_map('strtolower', $this_host))) {
            return false;
        }
        return true;
    }
    return false;
}

/* HTTP referer detection, return true when being forwarded from an unknown referer*/
function check_security_http_referer_enforcement()
{
    global $config;
    if (!isset($config['system']['webgui']['nohttpreferercheck']) && isset($_SERVER['HTTP_REFERER'])) {
        $referrer_host = str_replace(["[", "]"], "", parse_url($_SERVER['HTTP_REFERER'], PHP_URL_HOST));
        $this_host = [$config['system']['hostname'] . "." . $config['system']['domain'], $config['system']['hostname']];
        if (!empty($config['system']['webgui']['althostnames'])) {
            $this_host = array_merge($this_host, explode(" ", $config['system']['webgui']['althostnames']));
        }
        if ($referrer_host) {
            if (in_array(strtolower($referrer_host), array_map('strtolower', $this_host))) {
                return false;
            } elseif (isAuthLocalIP($referrer_host)) {
                return false;
            } elseif ($referrer_host == "127.0.0.1" || $referrer_host == "localhost") {
                // allow SSH port forwarded connections and links from localhost
                return false;
            }
        }
        return true;
    }
    return false;
}

/**
 * list the configured WebGui authentication servers of type webauthn
 * @return array authserver name keyed list of LocalWebAuthn connectors
 */
function webauthn_gui_servers()
{
    $result = [];
    $authFactory = new \OPNsense\Auth\AuthenticationFactory();
    $service = $authFactory->getService('WebGui');
    if ($service !== null) {
        foreach ($service->supportedAuthenticators() as $authname) {
            $auth = $authFactory->get($authname);
            if ($auth instanceof \OPNsense\Auth\LocalWebAuthn) {
                $result[$authname] = $auth;
            }
        }
    }
    return $result;
}

/**
 * establish the web session for an authenticated user and redirect to the requested page
 * @param string $username authenticated username
 * @param OPNsense\Auth\IAuthConnector $authenticator authenticator that granted access
 * @param string|null $password password when known, used for password policy validation
 */
function finish_webgui_login($username, $authenticator, $password = null)
{
    global $config;

    // Generate a new id to avoid session fixation
    session_regenerate_id();
    $_SESSION['Username'] = $authenticator->getUserName($username);
    $_SESSION['last_access'] = time();
    $_SESSION['protocol'] = $config['system']['webgui']['protocol'];
    if ($authenticator != null && $authenticator->shouldChangePassword($_SESSION['Username'], $password)) {
        $_SESSION['user_shouldChangePassword'] = true;
    }
    if (!isset($config['system']['webgui']['quietlogin'])) {
        auth_log(sprintf("Successful login for user '%s' from: %s", $username, $_SERVER['REMOTE_ADDR']), LOG_NOTICE);
    }
    if (!empty($_GET['url'])) {
        $uri = (new OPNsense\Core\SanitizeFilter())->sanitize($_GET['url'], 'local_uri');
        if (!empty($uri)) {
            /**
             * Intentionally kept url_safe(), although vsprintf isn't a safety measure here.
             * ref https://github.com/opnsense/core/issues/1168
             */
            header(url_safe("Location: {$uri}"));
        }
    } elseif (!empty($_SESSION['user_shouldChangePassword'])) {
        header("Location: /ui/user_portal");
    } else {
        if ($_SERVER['REQUEST_URI'] == "/") {
            // default landing page
            $acl = new OPNsense\Core\ACL();
            $url = $acl->getLandingPage($_SESSION['Username']);
            header(url_safe("Location: /{$url}"));
        } else {
            header(url_safe("Location: {$_SERVER['REQUEST_URI']}"));
        }
    }
    exit;
}

function session_auth()
{
    global $config;

    if (session_status() == PHP_SESSION_NONE) {
        // Handle HTTPS httponly and secure flags
        $currentCookieParams = session_get_cookie_params();
        session_set_cookie_params(
            $currentCookieParams["lifetime"],
            $currentCookieParams["path"],
            null,
            ($config['system']['webgui']['protocol'] == "https"),
            true
        );
        session_set_cookie_params(["SameSite" => "Lax"]);
        session_start();
    }

    // Detect protocol change
    if (!isset($_POST['login']) && !empty($_SESSION['Username']) && $_SESSION['protocol'] != $config['system']['webgui']['protocol']) {
        session_write_close();
        return false;
    }
    // check additional security measures
    if (empty($_SESSION['Username'])) {
        if (check_security_dns_rebind()) {
            display_error_form(sprintf(gettext('A potential %sDNS Rebind attack%s has been detected.%sTry to access the router by IP address instead of by hostname. You can disable this check if needed under System: Settings: Administration.'), '<a href="http://en.wikipedia.org/wiki/DNS_rebinding">', '</a>', '<br />'));
            exit;
        } elseif (check_security_http_referer_enforcement()) {
            display_error_form(sprintf(
                gettext('The HTTP_REFERER "%s" does not match the predefined settings. You can disable this check if needed under System: Settings: Administration.'),
                html_safe($_SERVER['HTTP_REFERER'])
            ));
            exit;
        }
    }

    /* Start a passwordless WebAuthn (passkey) login, issues the assertion challenge */
    if (isset($_POST['webauthn_start']) && empty($_SESSION['Username'])) {
        header("Content-Type: application/json");
        foreach (webauthn_gui_servers() as $authname => $auth) {
            if ($auth->isPasswordlessEnabled()) {
                $begin = $auth->webauthn()->assertBegin([], true);
                if ($begin !== null) {
                    $_SESSION['webauthn_auth'] = [
                        'mode' => 'passwordless',
                        'challenge' => $begin['challenge'],
                        'authserver' => $authname,
                        'expires' => time() + 300
                    ];
                    session_write_close();
                    echo json_encode(['status' => 'ok', 'args' => $begin['args']]);
                    exit;
                }
            }
        }
        session_write_close();
        echo json_encode(['status' => 'failed']);
        exit;
    }

    /* Validate a WebAuthn assertion, second factor (step 2) or passwordless */
    if (isset($_POST['webauthn_login']) && !empty($_POST['webauthn_response']) && empty($_SESSION['Username'])) {
        $webauthn_start_time = microtime(true);
        $pending = $_SESSION['webauthn_auth'] ?? null;
        /* challenges are single use, drop the pending state before validation */
        unset($_SESSION['webauthn_auth']);
        $username = false;
        $auth = null;
        if (is_array($pending) && !empty($pending['expires']) && $pending['expires'] >= time()) {
            $auth = (new \OPNsense\Auth\AuthenticationFactory())->get($pending['authserver']);
            if ($auth instanceof \OPNsense\Auth\LocalWebAuthn) {
                if ($pending['mode'] == 'passwordless') {
                    $username = $auth->authenticatePasswordless($_POST['webauthn_response'], $pending['challenge']);
                } elseif ($pending['mode'] == '2fa' && !empty($pending['username'])) {
                    if ($auth->verifyAssertion($pending['username'], $_POST['webauthn_response'], $pending['challenge'])) {
                        $username = $pending['username'];
                    }
                }
            }
        }
        if ($username !== false) {
            finish_webgui_login($username, $auth);
            /* not reached */
        }
        /* pad failures to roughly the same delay as failed password logins */
        $elapsed = microtime(true) - $webauthn_start_time;
        if ($elapsed < 2) {
            usleep((int)((2 - $elapsed) * 1000000));
        }
        auth_log("Web GUI webauthn authentication error from {$_SERVER['REMOTE_ADDR']}");
    }

    /* Validate incoming login request */
    if (isset($_POST['login']) && !empty($_POST['usernamefld']) && !empty($_POST['passwordfld'])) {
        $authFactory = new \OPNsense\Auth\AuthenticationFactory();
        $is_authenticated = $authFactory->authenticate("WebGui", $_POST['usernamefld'], $_POST['passwordfld']);

        if ($is_authenticated) {
            finish_webgui_login($_POST['usernamefld'], $authFactory->lastUsedAuth, $_POST['passwordfld']);
            /* not reached */
        } else {
            /*
             * A WebAuthn authenticator can not succeed from a single username/password
             * exchange, when the password matches and the user holds registered passkeys
             * continue with the assertion ceremony as second factor.
             */
            foreach (webauthn_gui_servers() as $authname => $auth) {
                $started = $auth->startSecondFactor($_POST['usernamefld'], $_POST['passwordfld']);
                if ($started !== false) {
                    $_SESSION['webauthn_auth'] = [
                        'mode' => '2fa',
                        'username' => $_POST['usernamefld'],
                        'challenge' => $started['challenge'],
                        'authserver' => $authname,
                        'expires' => time() + 300
                    ];
                    session_write_close();
                    set_language();
                    display_webauthn_form($started['args']);
                    exit;
                }
            }
            auth_log("Web GUI authentication error for '{$_POST['usernamefld']}' from {$_SERVER['REMOTE_ADDR']}");
        }
    }

    /* Show login page if they aren't logged in */
    if (empty($_SESSION['Username'])) {
        return false;
    }

    /* If session timeout isn't set, we don't mark sessions stale */
    if (empty($config['system']['webgui']['session_timeout'])) {
        /* Default to 4 hour timeout if one is not set */
        if ($_SESSION['last_access'] < (time() - 14400)) {
            $_GET['logout'] = true;
            $_SESSION['Logout'] = true;
        } else {
            $_SESSION['last_access'] = time();
        }
    } else {
        /* Check for stale session */
        if ($_SESSION['last_access'] < (time() - ($config['system']['webgui']['session_timeout'] * 60))) {
            $_GET['logout'] = true;
            $_SESSION['Logout'] = true;
        } else {
            $_SESSION['last_access'] = time();
        }
    }

    /* user hit the logout button */
    if (isset($_GET['logout'])) {
        if (isset($_SESSION['Logout'])) {
            auth_log(sprintf("Session timed out for user '%s' from: %s", $_SESSION['Username'], $_SERVER['REMOTE_ADDR']), LOG_NOTICE);
        } else {
            auth_log(sprintf("User logged out for user '%s' from: %s", $_SESSION['Username'], $_SERVER['REMOTE_ADDR']), LOG_NOTICE);
        }

        /* wipe out $_SESSION */
        $_SESSION = array();

        if (isset($_COOKIE[session_name()])) {
            $secure = $config['system']['webgui']['protocol'] == "https";
            setcookie(session_name(), '', time() - 42000, '/', '', $secure, true);
        }

        /* and destroy it */
        session_destroy();

        header(url_safe("Location: /"));
        exit;
    }

    session_write_close();
    return true;
}

/* Authenticate user - exit if failed */
if (!session_auth()) {
    set_language();
    if (!empty($_POST['webauthn_login'])) {
        $login_error = gettext('Authentication failed.');
    } elseif (!empty($_POST['usernamefld'])) {
        $login_error = gettext('Wrong username or password.');
    } else {
        $login_error = null;
    }
    display_login_form($login_error);
    exit;
}

set_language();

/*
 * redirect to first allowed page if requesting a wrong url
 */
if ($_SERVER['REQUEST_URI'] == '/') {
    $page = '/index.php';
} else {
    /* reconstruct page uri to use actual script location, mimic realpath() behaviour */
    $page = $_SERVER['SCRIPT_NAME'];
    $tmp_uri = parse_url($_SERVER['REQUEST_URI']);
    if (!empty($tmp_uri['query'])) {
        $page .= '?' . $tmp_uri['query'];
    }
}
if ($_SESSION['Username'] != 'root' && !$acl->isPageAccessible($_SESSION['Username'], $page)) {
    if (session_status() == PHP_SESSION_NONE) {
        session_start();
    }
    $page = $acl->getLandingPage($_SESSION['Username']);
    if (!empty($page)) {
        $username = empty($_SESSION['Username']) ? '(unknown)' : $_SESSION['Username'];
        if (!empty($_SERVER['REMOTE_ADDR'])) {
            $username .= '@' . $_SERVER['REMOTE_ADDR'];
        }
        log_msg("{$username} attempted to access {$_SERVER['REQUEST_URI']} but does not have access to that page. Redirecting to {$page}.");
        header(url_safe("Location: /{$page}"));
        exit;
    } else {
        display_error_form(gettext('No page assigned to this user! Click here to logout.'));
        exit;
    }
}

/*
 * determine if the user is allowed access to the requested page
 */
function display_error_form($text)
{
    $product = product::getInstance();

    ?><!doctype html>
<html lang="<?= get_current_lang() ?>" class="no-js">
  <head>

    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge">

    <meta name="robots" content="noindex, nofollow" />
    <meta name="keywords" content="" />
    <meta name="description" content="" />
    <meta name="copyright" content="" />
    <meta name="viewport" content="width=device-width, initial-scale=1, minimum-scale=1" />
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">

    <title><?= gettext('Error') ?> | <?= $product->name() ?></title>

    <link href="<?= cache_safe(get_themed_filename('/css/main.css')) ?>" rel="stylesheet">
    <link href="<?= cache_safe(get_themed_filename('/images/favicon.png')) ?>" rel="shortcut icon">

    <script src="/ui/js/jquery-3.5.1.min.js"></script>

  </head>
  <body class="page-login">
    <div id=container">
      <p>&nbsp;</p>
      <p style="text-align: center;">
        <a href="/index.php?logout"><?= $text ?></a>
      </p>
    </div>
  </body>
</html>
<?php }

function display_login_form($Login_Error)
{
    global $config;

    $product = product::getInstance();

    $webauthn_passwordless = false;
    foreach (webauthn_gui_servers() as $auth) {
        if ($auth->isPasswordlessEnabled() && $auth->webauthn()->isAvailable()) {
            $webauthn_passwordless = true;
            break;
        }
    }

    setcookie("cookie_test", bin2hex(random_bytes(16)), time() + 3600, '/', '', $config['system']['webgui']['protocol'] == 'https', true);
    $have_cookies = isset($_COOKIE["cookie_test"]);
    ?><!doctype html>
<html lang="<?= get_current_lang() ?>" class="no-js">
  <head>
    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge">

    <meta name="robots" content="noindex, nofollow" />
    <meta name="keywords" content="" />
    <meta name="description" content="" />
    <meta name="copyright" content="" />
    <meta name="viewport" content="width=device-width, initial-scale=1, minimum-scale=1" />
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">

    <title><?= gettext('Login') ?> | <?= $product->name() ?></title>

    <link href="<?= cache_safe(get_themed_filename('/css/main.css')) ?>" rel="stylesheet">
    <link href="<?= cache_safe(get_themed_filename('/images/favicon.png')) ?>" rel="shortcut icon">

    <script src="/ui/js/jquery-3.5.1.min.js"></script>

    <?php if (get_themed_filename('/js/theme.js', true)) : ?>
    <script src="<?= cache_safe(get_themed_filename('/js/theme.js')) ?>"></script>
    <?php endif ?>

  </head>
  <body class="page-login">

  <div class="container">
    <main class="login-modal-container">
      <header class="login-modal-head" style="height:50px;">
        <div class="navbar-brand">
    <?php if (get_themed_filename('/images/default-logo.svg', true)) : ?>
          <img src="<?= cache_safe(get_themed_filename('/images/default-logo.svg')) ?>" height="30" alt="logo" />
    <?php else : ?>
          <img src="<?= cache_safe(get_themed_filename('/images/default-logo.png')) ?>" height="30" alt="logo" />
    <?php endif ?>
        </div>
      </header>

      <div class="login-modal-content">
        <div id="inputerrors" class="text-danger"><?= !empty($Login_Error) ? $Login_Error : '&nbsp;' ?></div><br />

            <form class="clearfix" id="iform" name="iform" method="post" autocomplete="off">

        <div class="form-group">
          <label for="usernamefld"><?=gettext("Username:"); ?></label>
          <input id="usernamefld" type="text" name="usernamefld" class="form-control user" tabindex="1" autofocus="autofocus" autocapitalize="off" autocorrect="off" />
        </div>

        <div class="form-group">
          <label for="passwordfld"><?=gettext("Password:"); ?></label>
          <input id="passwordfld" type="password" name="passwordfld" class="form-control pwd" tabindex="2" />
        </div>

        <button type="submit" name="login" value="1" class="btn btn-primary pull-right"><?=gettext("Login"); ?></button>

      </form>


<?php    foreach ((new \OPNsense\Auth\AuthenticationFactory())->listSSOproviders('WebGui') as $provider):?>
<div class="login-sso-link-container">
    <?=$provider->renderLink();?>
</div>
<?php    endforeach;?>

<?php    if ($webauthn_passwordless): ?>
<div class="login-sso-link-container">
    <form method="post" id="webauthn_pl_form" style="display:none">
        <input type="hidden" name="webauthn_login" value="1" />
        <input type="hidden" name="webauthn_response" id="webauthn_pl_response" value="" />
    </form>
    <a href="#" id="webauthn_pl_btn" style="display:none">
        <i class="fa fa-key"></i> <?= gettext('Sign in with a passkey') ?>
    </a>
</div>
<script src="<?= cache_safe('/ui/js/opnsense_webauthn.js') ?>"></script>
<script>
    $( document ).ready(function() {
        if (!webauthnSupported()) {
            return;
        }
        $("#webauthn_pl_btn").show().click(function (e) {
            e.preventDefault();
            $.post(window.location.href, {webauthn_start: 'passwordless'}, function (data) {
                if (data.status !== 'ok') {
                    return;
                }
                navigator.credentials.get(webauthnPrepareGetOptions(data.args)).then(function (credential) {
                    $("#webauthn_pl_response").val(webauthnPackAssertion(credential));
                    $("#webauthn_pl_form").submit();
                }).catch(function () {
                    /* user aborted or authenticator error */
                });
            }, 'json');
        });
    });
</script>
<?php    endif ?>

      <?php if (!$have_cookies && isset($_POST['login'])) : ?>
        <br /><br />
        <span class="text-danger">
            <?= gettext("Your browser must support cookies to login."); ?>
        </span>
      <?php endif; ?>

          </div>

      </main>
      <div class="login-foot text-center">
        <a target="_blank" href="<?= $product->website() ?>"><?= $product->name() ?></a> (c) <?= $product->copyright_years() ?>
        <a target="_blank" href="<?= $product->copyright_url() ?>"><?= $product->copyright_owner() ?></a>
      </div>

    </div>

    </body>
  </html>
<?php }

function display_webauthn_form($publicKeyArgs)
{
    $product = product::getInstance();
    $args_json = json_encode($publicKeyArgs, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    ?><!doctype html>
<html lang="<?= get_current_lang() ?>" class="no-js">
  <head>
    <meta charset="UTF-8" />
    <meta http-equiv="X-UA-Compatible" content="IE=edge">

    <meta name="robots" content="noindex, nofollow" />
    <meta name="viewport" content="width=device-width, initial-scale=1, minimum-scale=1" />

    <title><?= gettext('Login') ?> | <?= $product->name() ?></title>

    <link href="<?= cache_safe(get_themed_filename('/css/main.css')) ?>" rel="stylesheet">
    <link href="<?= cache_safe(get_themed_filename('/images/favicon.png')) ?>" rel="shortcut icon">

    <script src="/ui/js/jquery-3.5.1.min.js"></script>
    <script src="<?= cache_safe('/ui/js/opnsense_webauthn.js') ?>"></script>

    <?php if (get_themed_filename('/js/theme.js', true)) : ?>
    <script src="<?= cache_safe(get_themed_filename('/js/theme.js')) ?>"></script>
    <?php endif ?>

  </head>
  <body class="page-login">

  <div class="container">
    <main class="login-modal-container">
      <header class="login-modal-head" style="height:50px;">
        <div class="navbar-brand">
    <?php if (get_themed_filename('/images/default-logo.svg', true)) : ?>
          <img src="<?= cache_safe(get_themed_filename('/images/default-logo.svg')) ?>" height="30" alt="logo" />
    <?php else : ?>
          <img src="<?= cache_safe(get_themed_filename('/images/default-logo.png')) ?>" height="30" alt="logo" />
    <?php endif ?>
        </div>
      </header>

      <div class="login-modal-content">
        <div id="inputerrors" class="text-danger" style="display:none"><?= gettext('Passkey validation failed or was cancelled, please retry.') ?></div><br />

        <p><?= gettext('Please confirm your identity with your passkey to complete the login.') ?></p>

        <form method="post" id="webauthn_iform">
          <input type="hidden" name="webauthn_login" value="1" />
          <input type="hidden" name="webauthn_response" id="webauthn_response" value="" />
        </form>

        <button type="button" id="webauthn_retry" class="btn btn-primary" style="display:none"><?= gettext('Retry') ?></button>
        <a href="/" class="pull-right"><?= gettext('Back to login') ?></a>

        <script>
            var webauthn_args = <?= $args_json ?>;
            function webauthn_ceremony() {
                $("#inputerrors").hide();
                if (!webauthnSupported()) {
                    $("#inputerrors").show();
                    return;
                }
                /* webauthnPrepareGetOptions mutates its input, hand it a fresh copy on every attempt */
                let options = webauthnPrepareGetOptions(JSON.parse(JSON.stringify(webauthn_args)));
                navigator.credentials.get(options).then(function (credential) {
                    $("#webauthn_response").val(webauthnPackAssertion(credential));
                    $("#webauthn_iform").submit();
                }).catch(function () {
                    $("#inputerrors").show();
                    $("#webauthn_retry").show();
                });
            }
            $( document ).ready(function() {
                $("#webauthn_retry").click(webauthn_ceremony);
                webauthn_ceremony();
            });
        </script>

      </div>

      </main>
      <div class="login-foot text-center">
        <a target="_blank" href="<?= $product->website() ?>"><?= $product->name() ?></a> (c) <?= $product->copyright_years() ?>
        <a target="_blank" href="<?= $product->copyright_url() ?>"><?= $product->copyright_owner() ?></a>
      </div>

    </div>

    </body>
  </html>
<?php }
