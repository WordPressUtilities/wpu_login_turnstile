<?php
defined('ABSPATH') || die;

/*
Plugin Name: WPU Login Turnstile
Description: Add Cloudflare Turnstile on WP Login
Version: 0.1.0
Author: Darklg
Author URI: https://darklg.me/
Text Domain: wpu_login_turnstile
Requires at least: 6.9
Requires PHP: 8.0
Tested up to: 7.1
Network: Optional
License: MIT License
License URI: https://opensource.org/licenses/MIT
*/

class WPU_Login_Turnstile {
    public function __construct() {
        add_action('login_form_login', function () {

            // Load the Turnstile script.
            add_action('login_enqueue_scripts', array(&$this, 'login_enqueue_scripts'));

            // Render the Turnstile widget.
            add_action('login_form', array(&$this, 'login_form'));

            // Validate interactive login requests only.
            if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
                add_filter('authenticate', array(&$this, 'authenticate'), PHP_INT_MAX);
            }
        });
    }

    public function login_enqueue_scripts() {
        if (!$this->is_configured()) {
            return;
        }

        wp_enqueue_script(
            'cloudflare-turnstile',
            'https://challenges.cloudflare.com/turnstile/v0/api.js',
            [],
            null,
            ['strategy' => 'defer']
        );
    }

    public function login_form() {
        if (!$this->is_configured()) {
            return;
        }

        echo '<div class="cf-turnstile"
                data-sitekey="' . esc_attr($this->get_site_key()) . '"
                data-action="wp-login"
                data-theme="light"
                data-size="flexible"
                data-language="auto"
                style="max-width:100%!important;margin: 1em 0">
            </div>';

            echo '<style>#login{min-width:350px}</style>';
    }

    public function authenticate($user) {
        // Fail closed if Turnstile is not configured.
        if (!$this->is_configured()) {
            return new WP_Error(
                'turnstile_configuration',
                __('Turnstile is not configured', 'wpu_login_turnstile')
            );
        }

        $token = $_POST['cf-turnstile-response'] ?? '';

        $token = is_string($token) ? wp_unslash($token) : '';

        if ($token === '' || strlen($token) > 2048) {
            return new WP_Error(
                'turnstile_missing_token',
                __('Please complete the anti-bot check', 'wpu_login_turnstile')
            );
        }

        // Validate the token against Cloudflare's API.
        $response = wp_remote_post(
            'https://challenges.cloudflare.com/turnstile/v0/siteverify',
            [
                'timeout' => 10,
                'body' => [
                    'secret' => $this->get_secret_key(),
                    'response' => $token
                ]
            ]
        );

        if (
            is_wp_error($response)
            || wp_remote_retrieve_response_code($response) !== 200
        ) {
            return new WP_Error(
                'turnstile_api_error',
                __('Anti-bot check temporarily unavailable', 'wpu_login_turnstile')
            );
        }

        $result = json_decode(wp_remote_retrieve_body($response), true);

        $hostname = wp_parse_url(wp_login_url(), PHP_URL_HOST);

        if (
            ($result['success'] ?? false) !== true
            || ($result['action'] ?? '') !== 'wp-login'
            || ($result['hostname'] ?? '') !== $hostname
        ) {
            return new WP_Error(
                'turnstile_validation_failed',
                __('Anti-bot check failed. Try again.', 'wpu_login_turnstile')
            );
        }

        return $user;
    }

    public function is_configured() {
        return $this->get_site_key() && $this->get_secret_key();
    }

    /* GETTERS */

    public function get_site_key() {
        if (defined('WPU_LOGIN_TURNSTILE_SITE_KEY')) {
            return WPU_LOGIN_TURNSTILE_SITE_KEY;
        }

        return '';
    }

    public function get_secret_key() {
        if (defined('WPU_LOGIN_TURNSTILE_SECRET_KEY')) {
            return WPU_LOGIN_TURNSTILE_SECRET_KEY;
        }
        return '';
    }

}

$wpu_login_turnstile = new WPU_Login_Turnstile();
