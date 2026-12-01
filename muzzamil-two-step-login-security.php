<?php
/**
 * Plugin Name: Muzzamil Two-Step Login Security
 * Plugin URI:  https://wordpress.org/plugins/muzzamil-two-step-login-security/
 * Description: Protect every WordPress account with two-step login security — scan a QR code with any TOTP app, or set up automatically with Google, Microsoft, or Facebook in one click.
 * Version:     1.1.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author:      Muzzamil Ahmed Khan
 * Author URI:  https://muzzamilahmedkhan.site/
 * License:     GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: muzzamil-two-step-login-security
 * Domain Path: /languages
 *
 * @package Muzzamil_Two_Step_Login_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'MUZZAMIL_TWO_STEP_LOGIN_SECURITY_VERSION', '1.1.0' );
define( 'MUZZAMIL_TWO_STEP_LOGIN_SECURITY_FILE', __FILE__ );
define( 'MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR', plugin_dir_path( __FILE__ ) );
define( 'MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL', plugin_dir_url( __FILE__ ) );

/**
 * Authenticator-app TOTP for individual WordPress accounts.
 *
 * Secrets are encrypted with the site's WordPress auth salt and OpenSSL AES-GCM.
 * Users who enable 2FA must provide a password and a current authenticator or
 * unused recovery code on the standard wp-login.php password form.
 */
final class Muzzamil_Two_Step_Login_Security {
	const META_SECRET                = '_two_factor_by_z_secret';
	const META_PENDING               = '_two_factor_by_z_pending';
	const META_PENDING_EXPIRY        = '_two_factor_by_z_pending_expiry';
	const META_LAST_STEP             = '_two_factor_by_z_last_step';
	const META_RECOVERY              = '_two_factor_by_z_recovery_hashes';
	const MENU_SLUG                  = 'muzzamil-two-step-login-security';
	const RECOVERY_FLASH_PREFIX      = 'muzzamil_two_step_recovery_';
	const NOTICE_FLASH_PREFIX        = 'muzzamil_two_step_notice_';
	const SETUP_SUCCESS_FLASH_PREFIX = 'muzzamil_two_step_setup_success_';

	/**
	 * Social login handler instance.
	 *
	 * @var Muzzamil_Two_Step_Login_Security_Social_Login
	 */
	public $social_login;

	/**
	 * Register plugin hooks.
	 */
	public function __construct() {
		add_action( 'admin_init', array( $this, 'maybe_redirect_after_activation' ) );
		add_action( 'admin_menu', array( $this, 'register_admin_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_assets' ) );
		add_action( 'admin_post_muzzamil_two_step_begin', array( $this, 'handle_begin_enrollment' ) );
		add_action( 'admin_post_two_factor_by_z_begin', array( $this, 'handle_begin_enrollment' ) );
		add_action( 'admin_post_muzzamil_two_step_confirm', array( $this, 'handle_confirm_enrollment' ) );
		add_action( 'admin_post_two_factor_by_z_confirm', array( $this, 'handle_confirm_enrollment' ) );
		add_action( 'admin_post_muzzamil_two_step_disable', array( $this, 'handle_disable' ) );
		add_action( 'admin_post_two_factor_by_z_disable', array( $this, 'handle_disable' ) );
		add_action( 'admin_post_muzzamil_two_step_recovery', array( $this, 'handle_regenerate_recovery_codes' ) );
		add_action( 'admin_post_two_factor_by_z_recovery', array( $this, 'handle_regenerate_recovery_codes' ) );
		add_action( 'admin_post_muzzamil_two_step_relogin_redirect', array( $this, 'handle_relogin_redirect' ) );
		add_action( 'login_form', array( $this, 'render_login_code_field' ) );
		add_filter( 'wp_authenticate_user', array( $this, 'require_second_factor' ), 99, 2 );
		add_filter( 'login_message', array( $this, 'login_notice' ) );

		require_once MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR . 'includes/class-muzzamil-two-step-login-security-social-login.php';
		$this->social_login = new Muzzamil_Two_Step_Login_Security_Social_Login( $this );
	}

	/**
	 * Redirect to the plugin settings page immediately after plugin activation.
	 */
	public function maybe_redirect_after_activation() {
		if ( get_transient( 'muzzamil_two_step_activation_redirect' ) ) {
			delete_transient( 'muzzamil_two_step_activation_redirect' );

			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Checking standard WordPress core activate-multi query parameter.
			if ( is_network_admin() || isset( $_GET['activate-multi'] ) ) {
				return;
			}

			if ( wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
				return;
			}

			wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG ) );
			exit;
		}
	}

	/**
	 * Log out the user and safely redirect them to the single-button verification login page.
	 */
	public function handle_relogin_redirect() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You must be signed in to complete setup.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_relogin' );
		$provider = isset( $_GET['provider'] ) ? sanitize_key( wp_unslash( $_GET['provider'] ) ) : '';

		wp_logout();
		$login_url = $this->login_redirect_url_with_notice(
			array(
				'zfa_relogin' => '1',
				'provider'    => $provider,
			)
		);
		wp_safe_redirect( $login_url );
		exit;
	}

	/**
	 * Build a wp-login.php URL signed with a nonce for public notice display.
	 *
	 * @param array $args Query arguments to append to wp_login_url().
	 * @return string
	 */
	public function login_redirect_url_with_notice( array $args ) {
		if ( ! is_user_logged_in() && defined( 'LOGGED_IN_COOKIE' ) && isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
		}
		$args['_zfa_nonce'] = wp_create_nonce( 'muzzamil_two_step_login_notice' );
		return add_query_arg( $args, wp_login_url() );
	}

	/**
	 * Add a left-side admin menu item for the current user's setup.
	 */
	public function register_admin_menu() {
		add_menu_page(
			__( 'Muzzamil Two-Step Security', 'muzzamil-two-step-login-security' ),
			__( 'Muzzamil Two-Step Security', 'muzzamil-two-step-login-security' ),
			'read',
			self::MENU_SLUG,
			array( $this, 'render_admin_page' ),
			'dashicons-shield',
			75
		);
	}

	/**
	 * Load only the small styles and local QR encoder on this plugin's screen.
	 *
	 * @param string $hook Current admin page hook.
	 */
	public function enqueue_admin_assets( $hook ) {
		$account_page = 'toplevel_page_' . self::MENU_SLUG;
		$social_page  = self::MENU_SLUG . '_page_muzzamil-two-step-social-login';
		if ( ! in_array( $hook, array( $account_page, $social_page ), true ) ) {
			return;
		}

		wp_enqueue_style(
			'muzzamil-two-step-admin',
			MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/admin.css',
			array(),
			(string) filemtime( MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR . 'assets/admin.css' )
		);

		$setup_deps = array();
		if ( $account_page === $hook ) {
			wp_enqueue_script(
				'muzzamil-two-step-qrcode',
				MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/qrcode-generator.js',
				array(),
				'1.4.4',
				true
			);
			$setup_deps[] = 'muzzamil-two-step-qrcode';
		}
		wp_enqueue_script(
			'muzzamil-two-step-setup',
			MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/setup.js',
			$setup_deps,
			(string) filemtime( MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR . 'assets/setup.js' ),
			true
		);
	}

	/**
	 * Render the account's enrollment and recovery settings.
	 */
	public function render_admin_page() {
		if ( ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You are not allowed to view this page.', 'muzzamil-two-step-login-security' ) );
		}

		$user_id          = get_current_user_id();
		$secret           = get_user_meta( $user_id, self::META_SECRET, true );
		$has_secret       = metadata_exists( 'user', $user_id, self::META_SECRET );
		$totp_enabled     = $has_secret && is_array( $secret ) && ! empty( $secret );
		$linked_providers = $this->social_login ? $this->social_login->get_user_linked_providers( $user_id ) : array();
		$enabled          = $totp_enabled || ! empty( $linked_providers );

		$notice_val = get_transient( self::NOTICE_FLASH_PREFIX . $user_id );
		$notice     = is_string( $notice_val ) ? sanitize_key( $notice_val ) : '';
		if ( false !== $notice_val ) {
			delete_transient( self::NOTICE_FLASH_PREFIX . $user_id );
		}

		$show_recovery = false !== get_transient( self::RECOVERY_FLASH_PREFIX . $user_id );

		$setup_val              = get_transient( self::SETUP_SUCCESS_FLASH_PREFIX . $user_id );
		$setup_success_provider = is_string( $setup_val ) ? sanitize_key( $setup_val ) : '';
		if ( false !== $setup_val ) {
			delete_transient( self::SETUP_SUCCESS_FLASH_PREFIX . $user_id );
		}

		echo '<div class="wrap two-factor-by-z">';
		$this->render_brand_shell(
			__( 'Muzzamil Two-Step Login Security', 'muzzamil-two-step-login-security' ),
			__( 'Protect your WordPress account with two-factor authentication.', 'muzzamil-two-step-login-security' )
		);

		$this->render_notice( $notice );

		if ( '' !== $setup_success_provider ) {
			$this->render_relogin_modal( $setup_success_provider );
		}

		if ( ! $this->encryption_available() ) {
			echo '<div class="notice notice-error"><p>';
			echo esc_html__( 'Muzzamil Two-Step Login Security needs PHP OpenSSL with AES-256-GCM support. Enrollment is unavailable until the server has that support.', 'muzzamil-two-step-login-security' );
			echo '</p></div>';
			echo '</div>';
			return;
		}

		if ( $has_secret && ! $totp_enabled && empty( $linked_providers ) ) {
			echo '<div class="notice notice-error"><p>';
			echo esc_html__( 'The saved two-factor data cannot be read. Login verification remains fail-closed. Ask a site administrator to restore the site salts or repair this account’s two-step metadata after verifying the account owner.', 'muzzamil-two-step-login-security' );
			echo '</p></div>';
			echo '</div>';
			return;
		}

		if ( $show_recovery ) {
			$this->render_recovery_codes();
		}

		if ( $enabled ) {
			$this->render_enabled_settings( $user_id );
		} else {
			$this->render_enrollment_settings( $user_id );
		}

		echo '</div>';
	}

	/**
	 * Render the branded hero, watermark, and preloader shared by admin screens.
	 *
	 * @param string $title   Page title.
	 * @param string $tagline Short descriptive line under the title.
	 */
	public function render_brand_shell( $title, $tagline ) {
		$photo_url = MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/owner-photo.webp';

		echo '<div class="two-factor-by-z-preloader" id="two-factor-by-z-preloader" aria-hidden="true">';
		echo '<div class="two-factor-by-z-preloader__inner">';
		echo '<img src="' . esc_url( $photo_url ) . '" alt="">';
		echo '<div class="two-factor-by-z-preloader__ring"></div>';
		/* translators: %s: Plugin name */
		echo '<span>' . esc_html( sprintf( __( 'Loading %s', 'muzzamil-two-step-login-security' ), $title ) ) . '</span>';
		echo '</div>';
		echo '</div>';

		echo '<div class="two-factor-by-z-watermark" aria-hidden="true"></div>';

		echo '<header class="two-factor-by-z-hero">';
		echo '<div class="two-factor-by-z-hero__logo"><img src="' . esc_url( $photo_url ) . '" alt=""></div>';
		echo '<div class="two-factor-by-z-hero__text">';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		echo '<p>' . esc_html( $tagline ) . '</p>';
		echo '</div>';
		echo '<span class="two-factor-by-z-hero__credit">' . esc_html__( 'Secured by Muzzamil Ahmed Khan', 'muzzamil-two-step-login-security' ) . '</span>';
		echo '</header>';
	}

	/**
	 * Render the post-setup re-login modal popup dialog.
	 *
	 * @param string $provider Provider key.
	 */
	private function render_relogin_modal( $provider ) {
		$providers   = $this->social_login ? $this->social_login->providers() : array();
		$label       = isset( $providers[ $provider ]['label'] ) ? $providers[ $provider ]['label'] : ucfirst( $provider );
		$relogin_url = wp_nonce_url(
			admin_url( 'admin-post.php?action=muzzamil_two_step_relogin_redirect&provider=' . rawurlencode( $provider ) ),
			'muzzamil_two_step_relogin'
		);

		echo '<div class="two-factor-by-z-modal-backdrop" id="two-factor-by-z-relogin-modal" role="dialog" aria-modal="true">';
		echo '<div class="two-factor-by-z-modal">';
		echo '<div class="two-factor-by-z-modal__icon"><span class="dashicons dashicons-yes-alt"></span></div>';
		echo '<h2>' . esc_html__( 'Two-Factor Setup Successful!', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p class="two-factor-by-z-modal__text">';
		printf(
			/* translators: %s: Provider name */
			esc_html__( 'You have successfully connected your %s account as your two-factor authentication method. To finalize and activate your two-factor protection, please re-login to WordPress now.', 'muzzamil-two-step-login-security' ),
			'<strong>' . esc_html( $label ) . '</strong>'
		);
		echo '</p>';
		echo '<div class="two-factor-by-z-modal__action">';
		echo '<a class="button button-primary button-hero two-factor-by-z-modal__btn" href="' . esc_url( $relogin_url ) . '">';
		/* translators: %s: Provider name */
		printf( esc_html__( 'Re-login to WordPress with %s', 'muzzamil-two-step-login-security' ), esc_html( $label ) );
		echo '</a>';
		echo '</div>';
		echo '</div>';
		echo '</div>';
	}

	/**
	 * Render a short-lived status notice after a settings action.
	 *
	 * @param string $notice Notice key from the redirect.
	 */
	private function render_notice( $notice ) {
		$messages = array(
			'disabled'        => array( 'success', __( 'Two-factor authentication has been disabled for this account.', 'muzzamil-two-step-login-security' ) ),
			'recovery'        => array( 'success', __( 'New recovery codes were created. The previous codes no longer work.', 'muzzamil-two-step-login-security' ) ),
			'pending-expired' => array( 'error', __( 'That setup session expired. Start setup again to get a new QR code.', 'muzzamil-two-step-login-security' ) ),
			'invalid-code'    => array( 'error', __( 'The code was not accepted. Check your authenticator app and try again.', 'muzzamil-two-step-login-security' ) ),
			'credentials'     => array( 'error', __( 'The password or verification code was not accepted.', 'muzzamil-two-step-login-security' ) ),
			'encryption'      => array( 'error', __( 'The secret could not be stored securely. Check that PHP OpenSSL is available, then try again.', 'muzzamil-two-step-login-security' ) ),
			'error'           => array( 'error', __( 'The request could not be completed. Please try again.', 'muzzamil-two-step-login-security' ) ),
		);

		if ( ! isset( $messages[ $notice ] ) ) {
			return;
		}

		$type = 'success' === $messages[ $notice ][0] ? 'success' : 'error';
		echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . esc_html( $messages[ $notice ][1] ) . '</p></div>';
	}

	/**
	 * Render initial enrollment with two options: Automatic (Recommended) and Manual (QR Code).
	 *
	 * @param int $user_id Current WordPress user ID.
	 */
	private function render_enrollment_settings( $user_id ) {
		$providers = $this->social_login ? $this->social_login->providers() : array();
		$is_admin  = current_user_can( 'manage_options' );

		echo '<div class="two-factor-by-z-setup-options">';

		// OPTION 1: Automatic Setup (Recommended).
		echo '<section class="two-factor-by-z__panel two-factor-by-z__panel--recommended">';
		echo '<div class="two-factor-by-z__badge">' . esc_html__( 'RECOMMENDED', 'muzzamil-two-step-login-security' ) . '</div>';
		echo '<h2>' . esc_html__( 'Automatic Setup (One-Click)', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Connect your Google, Microsoft, or Facebook account. This is the fastest and most seamless way to secure your account without typing six-digit codes.', 'muzzamil-two-step-login-security' ) . '</p>';

		echo '<div class="two-factor-by-z-auto-buttons">';
		foreach ( $providers as $provider_key => $details ) {
			/* translators: %s: Provider name */
			$label = sprintf( __( 'Setup with %s', 'muzzamil-two-step-login-security' ), $details['label'] );
			$mark  = $this->social_login ? $this->social_login->provider_mark( $provider_key ) : substr( $details['label'], 0, 1 );

			$setup_url = wp_nonce_url(
				admin_url( 'admin-post.php?action=muzzamil_two_step_oauth_setup_start&provider=' . rawurlencode( $provider_key ) ),
				'muzzamil_two_step_setup'
			);
			echo '<a href="' . esc_url( $setup_url ) . '" class="two-factor-by-z-btn two-factor-by-z-btn--' . esc_attr( $provider_key ) . '">';
			echo '<span class="two-factor-by-z-btn__mark">' . esc_html( $mark ) . '</span>';
			echo '<span class="two-factor-by-z-btn__label">' . esc_html( $label ) . '</span>';
			echo '</a>';
		}
		echo '</div>';
		echo '</section>';

		// OPTION 2: Manual Setup (Authenticator App).
		echo '<section class="two-factor-by-z__panel two-factor-by-z__panel--manual">';
		echo '<h2>' . esc_html__( 'Manual Setup (Authenticator App)', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Scan a QR code using Google Authenticator, Microsoft Authenticator, Authy, or any TOTP app and enter a six-digit code.', 'muzzamil-two-step-login-security' ) . '</p>';

		$pending        = get_user_meta( $user_id, self::META_PENDING, true );
		$pending_expiry = (int) get_user_meta( $user_id, self::META_PENDING_EXPIRY, true );
		$pending_secret = false;

		if ( is_array( $pending ) && $pending_expiry >= time() ) {
			$pending_secret = $this->decrypt_secret( $pending );
		} elseif ( ! empty( $pending ) ) {
			delete_user_meta( $user_id, self::META_PENDING );
			delete_user_meta( $user_id, self::META_PENDING_EXPIRY );
		}

		if ( ! is_string( $pending_secret ) || '' === $pending_secret ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="muzzamil_two_step_begin">';
			wp_nonce_field( 'muzzamil_two_step_begin' );
			echo '<button type="submit" class="button button-secondary">' . esc_html__( 'Setup with Authenticator App (Scan QR Code)', 'muzzamil-two-step-login-security' ) . '</button>';
			echo '</form>';
		} else {
			$user   = get_userdata( $user_id );
			$label  = $user ? $user->user_email : (string) $user_id;
			$issuer = get_bloginfo( 'name' );
			if ( '' === trim( $issuer ) ) {
				$issuer = 'Muzzamil Two-Step Security';
			}
			$issuer = sanitize_text_field( $issuer );
			$uri    = $this->build_otpauth_uri( $pending_secret, $issuer, $label );

			echo '<ol class="two-factor-by-z__steps">';
			echo '<li>' . esc_html__( 'Open your authenticator app and choose to add an account.', 'muzzamil-two-step-login-security' ) . '</li>';
			echo '<li>' . esc_html__( 'Scan this QR code, or enter the setup key manually.', 'muzzamil-two-step-login-security' ) . '</li>';
			echo '<li>' . esc_html__( 'Enter the current six-digit code from the app to verify setup.', 'muzzamil-two-step-login-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="two-factor-by-z__enrollment">';
			echo '<div class="two-factor-by-z__qr" data-otpauth="' . esc_attr( $uri ) . '" role="img" aria-label="' . esc_attr__( 'Authenticator setup QR code', 'muzzamil-two-step-login-security' ) . '">';
			echo '<p>' . esc_html__( 'Preparing QR code…', 'muzzamil-two-step-login-security' ) . '</p>';
			echo '</div>';
			echo '<div class="two-factor-by-z__manual">';
			echo '<h3>' . esc_html__( 'Can’t scan the QR code?', 'muzzamil-two-step-login-security' ) . '</h3>';
			echo '<p>' . esc_html__( 'Enter this setup key in your authenticator app. Keep it private.', 'muzzamil-two-step-login-security' ) . '</p>';
			echo '<code class="two-factor-by-z__secret">' . esc_html( $pending_secret ) . '</code>';
			echo '</div>';
			echo '</div>';
			echo '<form class="two-factor-by-z__verify" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="muzzamil_two_step_confirm">';
			wp_nonce_field( 'muzzamil_two_step_confirm' );
			echo '<label for="two-factor-by-z-setup-code">' . esc_html__( 'Authenticator code', 'muzzamil-two-step-login-security' ) . '</label>';
			echo '<input id="two-factor-by-z-setup-code" name="zfa_code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,8}" maxlength="8" required>';
			echo '<p class="description">' . esc_html__( 'Setup expires in 15 minutes. Your account is not protected until this code is verified.', 'muzzamil-two-step-login-security' ) . '</p>';
			echo '<button type="submit" class="button button-primary">' . esc_html__( 'Verify and enable', 'muzzamil-two-step-login-security' ) . '</button>';
			echo '</form>';
		}

		echo '</section>';
		echo '</div>'; // .two-factor-by-z-setup-options
	}

	/**
	 * Render enrolled status, recovery management, and a guarded disable form.
	 *
	 * @param int $user_id Current WordPress user ID.
	 */
	private function render_enabled_settings( $user_id ) {
		$totp_secret = get_user_meta( $user_id, self::META_SECRET, true );
		$has_totp    = metadata_exists( 'user', $user_id, self::META_SECRET ) && is_array( $totp_secret ) && ! empty( $totp_secret );
		$linked      = $this->social_login ? $this->social_login->get_user_linked_providers( $user_id ) : array();
		$providers   = $this->social_login ? $this->social_login->providers() : array();

		echo '<section class="two-factor-by-z__panel">';
		echo '<div class="two-factor-by-z__status">';
		echo '<span class="two-factor-by-z__status-dot" aria-hidden="true"></span>';
		echo '<div><h2>' . esc_html__( 'Two-factor authentication is on', 'muzzamil-two-step-login-security' ) . '</h2>';

		$methods_list = array();
		if ( $has_totp ) {
			$methods_list[] = __( 'Authenticator App (TOTP)', 'muzzamil-two-step-login-security' );
		}
		foreach ( $linked as $p ) {
			$p_label = isset( $providers[ $p ]['label'] ) ? $providers[ $p ]['label'] : ucfirst( $p );
			/* translators: %s: Provider name */
			$methods_list[] = sprintf( __( 'Automatic sign-in with %s', 'muzzamil-two-step-login-security' ), $p_label );
		}

		echo '<p>' . esc_html__( 'Active method(s):', 'muzzamil-two-step-login-security' ) . ' <strong>' . esc_html( implode( ', ', $methods_list ) ) . '</strong></p>';
		echo '</div>';
		echo '</div>';
		echo '</section>';

		echo '<section class="two-factor-by-z__panel">';
		echo '<h2>' . esc_html__( 'Recovery codes', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Each recovery code can be used once if you cannot access your authenticator or provider. Keep the codes somewhere private and separate from this site.', 'muzzamil-two-step-login-security' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="two-factor-by-z__sensitive-form">';
		echo '<input type="hidden" name="action" value="muzzamil_two_step_recovery">';
		wp_nonce_field( 'muzzamil_two_step_recovery' );
		$this->render_sensitive_fields( 'recovery' );
		echo '<button type="submit" class="button button-secondary">' . esc_html__( 'Create new recovery codes', 'muzzamil-two-step-login-security' ) . '</button>';
		echo '</form>';
		echo '</section>';

		if ( $has_totp ) {
			echo '<section class="two-factor-by-z__panel two-factor-by-z__panel--danger">';
			echo '<h2>' . esc_html__( 'Turn off authenticator app 2FA', 'muzzamil-two-step-login-security' ) . '</h2>';
			echo '<p>' . esc_html__( 'To turn it off, confirm your WordPress password and enter an authenticator or unused recovery code.', 'muzzamil-two-step-login-security' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="two-factor-by-z__sensitive-form">';
			echo '<input type="hidden" name="action" value="muzzamil_two_step_disable">';
			wp_nonce_field( 'muzzamil_two_step_disable' );
			$this->render_sensitive_fields( 'disable' );
			echo '<button type="submit" class="button button-link-delete">' . esc_html__( 'Disable authenticator authentication', 'muzzamil-two-step-login-security' ) . '</button>';
			echo '</form>';
			echo '</section>';
		}
	}

	/**
	 * Render credential fields used for sensitive account changes.
	 *
	 * @param string $form_suffix Form suffix used to build unique field IDs.
	 */
	private function render_sensitive_fields( $form_suffix ) {
		$password_id = 'two-factor-by-z-' . sanitize_key( $form_suffix ) . '-password';
		$code_id     = 'two-factor-by-z-' . sanitize_key( $form_suffix ) . '-code';
		echo '<p><label for="' . esc_attr( $password_id ) . '">' . esc_html__( 'Current WordPress password', 'muzzamil-two-step-login-security' ) . '</label><br>';
		echo '<input id="' . esc_attr( $password_id ) . '" class="regular-text" type="password" name="zfa_password" autocomplete="current-password" required></p>';
		echo '<p><label for="' . esc_attr( $code_id ) . '">' . esc_html__( 'Authenticator or recovery code', 'muzzamil-two-step-login-security' ) . '</label><br>';
		echo '<input id="' . esc_attr( $code_id ) . '" class="regular-text" type="text" name="zfa_code" autocomplete="one-time-code" required></p>';
	}

	/**
	 * Display one-time recovery codes after they have been generated.
	 */
	private function render_recovery_codes() {
		$codes = get_transient( self::RECOVERY_FLASH_PREFIX . get_current_user_id() );

		echo '<section class="two-factor-by-z__panel two-factor-by-z__recovery">';
		echo '<h2>' . esc_html__( 'Save your recovery codes now', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'These codes are shown once. Each one can replace an authenticator code one time. Anyone with a recovery code can access your account, so store them securely.', 'muzzamil-two-step-login-security' ) . '</p>';

		if ( is_array( $codes ) && ! empty( $codes ) ) {
			delete_transient( self::RECOVERY_FLASH_PREFIX . get_current_user_id() );
			echo '<ul class="two-factor-by-z__codes">';
			foreach ( $codes as $code ) {
				echo '<li><code>' . esc_html( $code ) . '</code></li>';
			}
			echo '</ul>';
			echo '<button type="button" class="button" data-copy-codes>' . esc_html__( 'Copy recovery codes', 'muzzamil-two-step-login-security' ) . '</button>';
			echo '<p class="description" data-copy-status aria-live="polite"></p>';
		} else {
			echo '<p class="notice notice-warning inline"><strong>' . esc_html__( 'The one-time display has expired or was already opened. Create new recovery codes below if you did not save them.', 'muzzamil-two-step-login-security' ) . '</strong></p>';
		}

		echo '<p><a class="button" href="' . esc_url( add_query_arg( 'page', self::MENU_SLUG, admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'Return to settings', 'muzzamil-two-step-login-security' ) . '</a></p>';
		echo '</section>';
	}

	/**
	 * Start enrollment and save a temporary encrypted secret.
	 */
	public function handle_begin_enrollment() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You must be signed in to change these settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_begin' );
		$user_id = get_current_user_id();

		if ( metadata_exists( 'user', $user_id, self::META_SECRET ) ) {
			$this->redirect_to_settings( 'error' );
		}

		try {
			$secret = $this->base32_encode( random_bytes( 20 ) );
			$stored = $this->encrypt_secret( $secret );
		} catch ( Exception $exception ) {
			$stored = false;
		}

		if ( false === $stored ) {
			$this->redirect_to_settings( 'encryption' );
		}

		update_user_meta( $user_id, self::META_PENDING, $stored );
		update_user_meta( $user_id, self::META_PENDING_EXPIRY, time() + ( 15 * MINUTE_IN_SECONDS ) );
		$this->redirect_to_settings();
	}

	/**
	 * Verify a code from the authenticator before enabling 2FA.
	 */
	public function handle_confirm_enrollment() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You must be signed in to change these settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_confirm' );
		$user_id = get_current_user_id();
		if ( metadata_exists( 'user', $user_id, self::META_SECRET ) ) {
			$this->redirect_to_settings( 'error' );
		}
		$pending = get_user_meta( $user_id, self::META_PENDING, true );
		$expiry  = (int) get_user_meta( $user_id, self::META_PENDING_EXPIRY, true );

		if ( ! is_array( $pending ) || $expiry < time() ) {
			delete_user_meta( $user_id, self::META_PENDING );
			delete_user_meta( $user_id, self::META_PENDING_EXPIRY );
			$this->redirect_to_settings( 'pending-expired' );
		}

		$secret   = $this->decrypt_secret( $pending );
		$raw_code = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) : '';
		$code     = trim( $raw_code );
		$step     = is_string( $secret ) ? $this->matching_totp_step( $secret, $code, time() ) : false;

		if ( false === $step ) {
			$this->redirect_to_settings( 'invalid-code' );
		}

		$stored_secret = $this->encrypt_secret( $secret );
		if ( false === $stored_secret ) {
			$this->redirect_to_settings( 'encryption' );
		}

		update_user_meta( $user_id, self::META_SECRET, $stored_secret );
		update_user_meta( $user_id, self::META_LAST_STEP, (int) $step );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_PENDING_EXPIRY );
		wp_logout();
		wp_safe_redirect( $this->login_redirect_url_with_notice( array( 'zfa_enabled' => '1' ) ) );
		exit;
	}

	/**
	 * Require the password and a valid second factor before disabling 2FA.
	 */
	public function handle_disable() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You must be signed in to change these settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_disable' );
		$user_id = get_current_user_id();

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords intentionally retain raw characters for wp_check_password().
		$password = isset( $_POST['zfa_password'] ) && is_string( $_POST['zfa_password'] ) ? (string) wp_unslash( $_POST['zfa_password'] ) : '';
		$code     = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) ) : '';

		if ( ! $this->verify_sensitive_action( $user_id, $password, $code ) ) {
			$this->redirect_to_settings( 'credentials' );
		}

		$this->clear_user_factors( $user_id );
		$this->redirect_to_settings( 'disabled' );
	}

	/**
	 * Replace recovery codes after re-authentication.
	 */
	public function handle_regenerate_recovery_codes() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You must be signed in to change these settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_recovery' );
		$user_id = get_current_user_id();

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords intentionally retain raw characters for wp_check_password().
		$password = isset( $_POST['zfa_password'] ) && is_string( $_POST['zfa_password'] ) ? (string) wp_unslash( $_POST['zfa_password'] ) : '';
		$code     = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) ) : '';

		if ( ! $this->verify_sensitive_action( $user_id, $password, $code ) ) {
			$this->redirect_to_settings( 'credentials' );
		}

		$codes = $this->replace_recovery_codes( $user_id );
		set_transient( self::RECOVERY_FLASH_PREFIX . $user_id, $codes, 10 * MINUTE_IN_SECONDS );
		$this->redirect_to_settings( 'recovery' );
	}

	/**
	 * Render the additional code field on the standard WordPress login form.
	 */
	public function render_login_code_field() {
		wp_nonce_field( 'muzzamil_two_step_login_code', 'zfa_login_nonce' );
		echo '<p class="two-factor-by-z-login-field">';
		echo '<label for="zfa_code">' . esc_html__( 'Authenticator or recovery code', 'muzzamil-two-step-login-security' ) . '<br>';
		echo '<input type="text" name="zfa_code" id="zfa_code" class="input" value="" size="20" autocomplete="one-time-code"></label>';
		echo '</p>';
		echo '<p class="description">' . esc_html__( 'Only required for accounts that have enabled Muzzamil Two-Step Security.', 'muzzamil-two-step-login-security' ) . '</p>';
	}

	// phpcs:disable Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- $password is required by the wp_authenticate_user filter signature.
	/**
	 * Enforce a second factor after WordPress has checked the password.
	 *
	 * @param WP_User|WP_Error $user     Authenticated WordPress user or error.
	 * @param string           $password Password supplied to WordPress.
	 * @return WP_User|WP_Error
	 */
	public function require_second_factor( $user, $password ) {
		if ( is_wp_error( $user ) || ! ( $user instanceof WP_User ) || ! $this->is_standard_login_request() ) {
			return $user;
		}

		$stored_secret = get_user_meta( $user->ID, self::META_SECRET, true );
		if ( ! metadata_exists( 'user', $user->ID, self::META_SECRET ) ) {
			if ( $this->social_login && $this->social_login->has_linked_provider( $user->ID ) ) {
				$linked    = $this->social_login->get_user_linked_providers( $user->ID );
				$names     = array();
				$providers = $this->social_login->providers();
				foreach ( $linked as $p ) {
					$names[] = isset( $providers[ $p ]['label'] ) ? $providers[ $p ]['label'] : ucfirst( $p );
				}
				return new WP_Error(
					'zfa_social_required',
					sprintf(
						/* translators: %s: Provider names */
						__( 'Two-factor authentication is active on this account. Please sign in using %s below.', 'muzzamil-two-step-login-security' ),
						implode( ', ', $names )
					)
				);
			}
			return $user;
		}
		if ( ! is_array( $stored_secret ) || empty( $stored_secret ) ) {
			return new WP_Error(
				'zfa_secret_unavailable',
				__( 'Two-factor settings for this account could not be read. Contact the site administrator.', 'muzzamil-two-step-login-security' )
			);
		}

		if ( ! isset( $_POST['zfa_login_nonce'] )
			|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['zfa_login_nonce'] ) ), 'muzzamil_two_step_login_code' ) ) {
			return new WP_Error(
				'zfa_invalid_nonce',
				__( 'Your login form session expired. Refresh the page and enter your authenticator code again.', 'muzzamil-two-step-login-security' )
			);
		}

		$code = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] )
			? trim( sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) )
			: '';
		if ( '' === $code ) {
			return new WP_Error(
				'zfa_code_required',
				__( 'Enter the authenticator or recovery code for this account.', 'muzzamil-two-step-login-security' )
			);
		}

		if ( $this->is_rate_limited( $user->ID ) ) {
			return new WP_Error(
				'zfa_rate_limited',
				__( 'Too many verification attempts. Wait a few minutes, then try again.', 'muzzamil-two-step-login-security' )
			);
		}

		if ( ! $this->verify_and_consume_factor( $user->ID, $stored_secret, $code ) ) {
			$this->record_failed_attempt( $user->ID );
			return new WP_Error(
				'zfa_invalid_code',
				__( 'The authenticator or recovery code is incorrect. Try again.', 'muzzamil-two-step-login-security' )
			);
		}

		$this->clear_failed_attempts( $user->ID );
		return $user;
	}
	// phpcs:enable Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed

	/**
	 * Explain why the login form has a code field after setup.
	 *
	 * @param string $message Existing login message.
	 * @return string
	 */
	public function login_notice( $message ) {
		if ( isset( $_GET['_zfa_nonce'], $_GET['zfa_enabled'] )
			&& wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_zfa_nonce'] ) ), 'muzzamil_two_step_login_notice' )
			&& '1' === sanitize_text_field( wp_unslash( $_GET['zfa_enabled'] ) ) ) {
			$message .= '<p class="message">' . esc_html__( 'Muzzamil Two-Step Security is enabled. Sign in with your WordPress password and authenticator code.', 'muzzamil-two-step-login-security' ) . '</p>';
		}
		return $message;
	}

	/**
	 * Verify the password and consume a TOTP or recovery code for a settings change.
	 *
	 * @param int    $user_id  User ID.
	 * @param string $password Current WordPress password.
	 * @param string $code     Submitted TOTP or recovery code.
	 * @return bool
	 */
	private function verify_sensitive_action( $user_id, $password, $code ) {
		$user   = get_userdata( $user_id );
		$secret = get_user_meta( $user_id, self::META_SECRET, true );

		if ( ! $user || ! is_array( $secret ) || '' === $password || ! wp_check_password( $password, $user->user_pass, $user_id ) ) {
			return false;
		}

		return $this->verify_and_consume_factor( $user_id, $secret, $code );
	}

	/**
	 * Re-authenticate a user before linking or unlinking a social identity.
	 *
	 * Users with local TOTP enabled must also provide a valid TOTP or recovery
	 * code. Social sign-in itself is intentionally an alternate login method and
	 * does not call this method.
	 *
	 * @param int    $user_id User ID.
	 * @param string $password Current WordPress password.
	 * @param string $code Authenticator or recovery code, when local TOTP is on.
	 * @return bool
	 */
	public function verify_current_password_and_optional_factor( $user_id, $password, $code ) {
		$user = get_userdata( $user_id );
		if ( ! $user || '' === $password || ! wp_check_password( $password, $user->user_pass, $user_id ) ) {
			return false;
		}

		if ( ! metadata_exists( 'user', $user_id, self::META_SECRET ) ) {
			return true;
		}

		$stored_secret = get_user_meta( $user_id, self::META_SECRET, true );
		if ( ! is_array( $stored_secret ) || empty( $stored_secret ) ) {
			return false;
		}

		return $this->verify_and_consume_factor( $user_id, $stored_secret, $code );
	}

	/**
	 * Verify and consume either a new TOTP step or one unused recovery code.
	 *
	 * @param int    $user_id User ID.
	 * @param array  $stored_secret Encrypted secret.
	 * @param string $code Submitted code.
	 * @return bool
	 */
	private function verify_and_consume_factor( $user_id, $stored_secret, $code ) {
		$secret = $this->decrypt_secret( $stored_secret );
		if ( ! is_string( $secret ) || '' === $secret ) {
			return false;
		}

		$step = $this->matching_totp_step( $secret, $code, time() );
		if ( false !== $step ) {
			$stored_last_step = get_user_meta( $user_id, self::META_LAST_STEP, true );
			$last_step        = (int) $stored_last_step;
			if ( $step <= $last_step ) {
				return false;
			}
			// Use the previous value as a compare-and-swap guard so two concurrent
			// requests cannot both consume the same TOTP time-step.
			return (bool) update_user_meta( $user_id, self::META_LAST_STEP, (int) $step, $stored_last_step );
		}

		return $this->consume_recovery_code( $user_id, $code );
	}

	/**
	 * Find an unused matching recovery code and remove it.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code Submitted code.
	 * @return bool
	 */
	private function consume_recovery_code( $user_id, $code ) {
		$normalized = strtoupper( preg_replace( '/[^A-Z0-9]/i', '', $code ) );
		if ( ! preg_match( '/^[A-F0-9]{12}$/', $normalized ) ) {
			return false;
		}

		$hashes = get_user_meta( $user_id, self::META_RECOVERY, true );
		if ( ! is_array( $hashes ) ) {
			return false;
		}

		$target_hash = hash_hmac( 'sha256', $normalized, wp_salt( 'auth' ) );
		$found       = false;
		$remaining   = array();

		foreach ( $hashes as $hash ) {
			if ( is_string( $hash ) && hash_equals( $hash, $target_hash ) ) {
				$found = true;
				continue;
			}
			$remaining[] = $hash;
		}

		if ( $found ) {
			// Compare-and-swap prevents two simultaneous requests from consuming
			// the same one-time code.
			return (bool) update_user_meta( $user_id, self::META_RECOVERY, $remaining, $hashes );
		}

		return false;
	}

	/**
	 * Generate new one-time recovery codes and persist only keyed hashes.
	 *
	 * @param int $user_id User ID.
	 * @return string[] Plaintext codes for one-time display.
	 */
	private function replace_recovery_codes( $user_id ) {
		$codes  = array();
		$hashes = array();

		for ( $index = 0; $index < 10; $index++ ) {
			$plain    = strtoupper( bin2hex( random_bytes( 6 ) ) );
			$codes[]  = substr( $plain, 0, 4 ) . '-' . substr( $plain, 4, 4 ) . '-' . substr( $plain, 8, 4 );
			$hashes[] = hash_hmac( 'sha256', $plain, wp_salt( 'auth' ) );
		}

		update_user_meta( $user_id, self::META_RECOVERY, $hashes );
		return $codes;
	}

	/**
	 * Delete all plugin metadata for a user.
	 *
	 * @param int $user_id User ID.
	 */
	private function clear_user_factors( $user_id ) {
		delete_user_meta( $user_id, self::META_SECRET );
		delete_user_meta( $user_id, self::META_PENDING );
		delete_user_meta( $user_id, self::META_PENDING_EXPIRY );
		delete_user_meta( $user_id, self::META_LAST_STEP );
		delete_user_meta( $user_id, self::META_RECOVERY );
		delete_transient( self::RECOVERY_FLASH_PREFIX . $user_id );
	}

	/**
	 * Redirect to the plugin screen after a form action.
	 *
	 * @param string $notice Notice key.
	 */
	private function redirect_to_settings( $notice = '' ) {
		if ( '' !== $notice ) {
			set_transient( self::NOTICE_FLASH_PREFIX . get_current_user_id(), sanitize_key( $notice ), 2 * MINUTE_IN_SECONDS );
		}
		$url = add_query_arg( 'page', self::MENU_SLUG, admin_url( 'admin.php' ) );
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Check that the current request is the standard interactive login page.
	 *
	 * @return bool
	 */
	private function is_standard_login_request() {
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return false;
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return false;
		}
		if ( empty( $_SERVER['SCRIPT_NAME'] ) ) {
			return false;
		}

		$script = sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) );
		return 'wp-login.php' === basename( $script );
	}

	/**
	 * Check whether local authenticated encryption is available.
	 *
	 * @return bool
	 */
	public function encryption_available() {
		return function_exists( 'openssl_encrypt' ) && function_exists( 'openssl_decrypt' )
			&& in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true );
	}

	/**
	 * Encrypt a secret for storage in user metadata.
	 *
	 * @param string $secret Plaintext secret.
	 * @return array|false
	 */
	public function encrypt_secret( $secret ) {
		if ( ! $this->encryption_available() ) {
			return false;
		}

		try {
			$nonce = random_bytes( 12 );
		} catch ( Exception $exception ) {
			return false;
		}

		$tag        = '';
		$ciphertext = openssl_encrypt(
			$secret,
			'aes-256-gcm',
			$this->encryption_key(),
			OPENSSL_RAW_DATA,
			$nonce,
			$tag,
			'two-factor-by-z:v1'
		);

		if ( false === $ciphertext || '' === $tag ) {
			return false;
		}

		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Base64 only encodes the AES-GCM encrypted blob for user-meta storage; it is not used to hide code.
		return array(
			'v'     => 1,
			'nonce' => base64_encode( $nonce ),
			'tag'   => base64_encode( $tag ),
			'data'  => base64_encode( $ciphertext ),
		);
		// phpcs:enable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Decrypt and authenticate a stored secret.
	 *
	 * @param mixed $stored Stored metadata.
	 * @return string|false
	 */
	public function decrypt_secret( $stored ) {
		if ( ! $this->encryption_available() || ! is_array( $stored ) || 1 !== ( isset( $stored['v'] ) ? (int) $stored['v'] : 0 ) ) {
			return false;
		}
		foreach ( array( 'nonce', 'tag', 'data' ) as $key ) {
			if ( empty( $stored[ $key ] ) || ! is_string( $stored[ $key ] ) ) {
				return false;
			}
		}

		// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decodes the AES-GCM encrypted blob read back from user meta.
		$nonce      = base64_decode( $stored['nonce'], true );
		$tag        = base64_decode( $stored['tag'], true );
		$ciphertext = base64_decode( $stored['data'], true );
		// phpcs:enable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $nonce || false === $tag || false === $ciphertext || 12 !== strlen( $nonce ) || 16 !== strlen( $tag ) ) {
			return false;
		}

		$secret = openssl_decrypt(
			$ciphertext,
			'aes-256-gcm',
			$this->encryption_key(),
			OPENSSL_RAW_DATA,
			$nonce,
			$tag,
			'two-factor-by-z:v1'
		);

		return is_string( $secret ) ? $secret : false;
	}

	/**
	 * Derive a site-specific encryption key from WordPress's auth salt.
	 *
	 * @return string
	 */
	private function encryption_key() {
		return hash( 'sha256', wp_salt( 'auth' ) . '|Two Factor by Z|v1', true );
	}

	/**
	 * Create an unpadded RFC 4648 Base32 string.
	 *
	 * @param string $bytes Binary bytes.
	 * @return string
	 */
	private function base32_encode( $bytes ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$buffer   = 0;
		$bits     = 0;
		$output   = '';

		for ( $index = 0, $length = strlen( $bytes ); $index < $length; $index++ ) {
			$buffer = ( $buffer << 8 ) | ord( $bytes[ $index ] );
			$bits  += 8;
			while ( $bits >= 5 ) {
				$bits   -= 5;
				$output .= $alphabet[ ( $buffer >> $bits ) & 31 ];
			}
			$buffer &= ( 1 << $bits ) - 1;
		}

		if ( $bits > 0 ) {
			$output .= $alphabet[ ( $buffer << ( 5 - $bits ) ) & 31 ];
		}

		return $output;
	}

	/**
	 * Decode a Base32 authenticator secret.
	 *
	 * @param string $secret Base32 secret.
	 * @return string|false
	 */
	private function base32_decode( $secret ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret   = strtoupper( preg_replace( '/[\s=-]/', '', $secret ) );
		$buffer   = 0;
		$bits     = 0;
		$output   = '';

		for ( $index = 0, $length = strlen( $secret ); $index < $length; $index++ ) {
			$value = strpos( $alphabet, $secret[ $index ] );
			if ( false === $value ) {
				return false;
			}
			$buffer = ( $buffer << 5 ) | $value;
			$bits  += 5;
			if ( $bits >= 8 ) {
				$bits   -= 8;
				$output .= chr( ( $buffer >> $bits ) & 255 );
			}
			$buffer &= ( 1 << $bits ) - 1;
		}

		return '' !== $output ? $output : false;
	}

	/**
	 * Return the TOTP counter matching a code within a one-step clock window.
	 *
	 * @param string $secret Base32 secret.
	 * @param string $code Submitted 6-digit code.
	 * @param int    $time Unix timestamp.
	 * @return int|false
	 */
	private function matching_totp_step( $secret, $code, $time ) {
		$code = preg_replace( '/\s+/', '', $code );
		if ( ! preg_match( '/^[0-9]{6}$/', $code ) ) {
			return false;
		}

		$key = $this->base32_decode( $secret );
		if ( false === $key ) {
			return false;
		}

		$current_step = (int) floor( $time / 30 );
		for ( $offset = -1; $offset <= 1; $offset++ ) {
			$step = $current_step + $offset;
			if ( $step < 0 ) {
				continue;
			}
			if ( hash_equals( $this->totp_for_step( $key, $step ), $code ) ) {
				return $step;
			}
		}

		return false;
	}

	/**
	 * Calculate one RFC 6238 six-digit value using HMAC-SHA1.
	 *
	 * @param string $key Binary key.
	 * @param int    $step 30-second counter.
	 * @return string
	 */
	private function totp_for_step( $key, $step ) {
		$counter = pack( 'N2', intdiv( $step, 4294967296 ), $step % 4294967296 );
		$hash    = hash_hmac( 'sha1', $counter, $key, true );
		$offset  = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0f;
		$binary  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xff );

		return str_pad( (string) ( $binary % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Build the standard otpauth URI; QR encoding remains on the local page.
	 *
	 * @param string $secret Base32 secret.
	 * @param string $issuer Issuer label.
	 * @param string $account Account label.
	 * @return string
	 */
	private function build_otpauth_uri( $secret, $issuer, $account ) {
		$issuer  = trim( $issuer );
		$account = trim( $account );
		$label   = rawurlencode( $issuer . ':' . $account );
		$query   = http_build_query(
			array(
				'secret'    => $secret,
				'issuer'    => $issuer,
				'algorithm' => 'SHA1',
				'digits'    => 6,
				'period'    => 30,
			),
			'',
			'&',
			PHP_QUERY_RFC3986
		);

		return 'otpauth://totp/' . $label . '?' . $query;
	}

	/**
	 * Apply a per-user and per-IP delay after repeated invalid factors.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public function is_rate_limited( $user_id ) {
		$state = get_transient( $this->attempt_transient_key( $user_id ) );
		return is_array( $state ) && isset( $state['count'] ) && (int) $state['count'] >= 10;
	}

	/**
	 * Record a failed factor attempt, keeping the window to 10 minutes.
	 *
	 * @param int $user_id User ID.
	 */
	public function record_failed_attempt( $user_id ) {
		$key   = $this->attempt_transient_key( $user_id );
		$state = get_transient( $key );
		$count = is_array( $state ) && isset( $state['count'] ) ? (int) $state['count'] + 1 : 1;
		set_transient( $key, array( 'count' => $count ), 10 * MINUTE_IN_SECONDS );
	}

	/**
	 * Clear failed attempts after successful verification.
	 *
	 * @param int $user_id User ID.
	 */
	public function clear_failed_attempts( $user_id ) {
		delete_transient( $this->attempt_transient_key( $user_id ) );
	}

	/**
	 * Build an opaque attempt-counter key without storing an IP address.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	private function attempt_transient_key( $user_id ) {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
		return 'muzzamil_two_step_attempt_' . substr( hash_hmac( 'sha256', $user_id . '|' . $ip, wp_salt( 'auth' ) ), 0, 32 );
	}

	/**
	 * Set a transient on activation to trigger redirect to the plugin settings page.
	 */
	public static function activate() {
		set_transient( 'muzzamil_two_step_activation_redirect', true, 60 );
	}
}

new Muzzamil_Two_Step_Login_Security();

register_activation_hook( MUZZAMIL_TWO_STEP_LOGIN_SECURITY_FILE, array( 'Muzzamil_Two_Step_Login_Security', 'activate' ) );
