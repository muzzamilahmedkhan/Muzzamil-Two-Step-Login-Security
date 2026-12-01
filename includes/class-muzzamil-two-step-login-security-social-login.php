<?php
/**
 * Social login and identity linking for Muzzamil Two-Step Login Security.
 *
 * @package Muzzamil_Two_Step_Login_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * OAuth 2.0 sign-in for existing WordPress accounts.
 *
 * The provider subject is linked explicitly by an already-authenticated user.
 * Email addresses are never used to discover or link WordPress accounts.
 */
final class Muzzamil_Two_Step_Login_Security_Social_Login {
	const CLIENT_OPTION                   = 'muzzamil_two_step_oauth_clients';
	const ADMIN_MENU_SLUG                 = 'muzzamil-two-step-social-login';
	const STATE_PREFIX                    = 'muzzamil_two_step_oauth_state_';
	const SOCIAL_NOTICE_FLASH_PREFIX      = 'muzzamil_two_step_social_notice_';
	const OAUTH_NOTICE_FLASH_PREFIX       = 'muzzamil_two_step_oauth_notice_';
	const CONFIGURE_PROVIDER_FLASH_PREFIX = 'muzzamil_two_step_cfg_provider_';

	/**
	 * Parent plugin instance used for secret encryption and re-authentication.
	 *
	 * @var Muzzamil_Two_Step_Login_Security
	 */
	private $core;

	/**
	 * Register OAuth, login-form, and settings hooks.
	 *
	 * @param Muzzamil_Two_Step_Login_Security $core Parent plugin instance.
	 */
	public function __construct( $core ) {
		$this->core = $core;

		add_action( 'admin_menu', array( $this, 'register_admin_menu' ) );
		add_action( 'admin_post_muzzamil_two_step_save_oauth', array( $this, 'handle_save_settings' ) );
		add_action( 'admin_post_muzzamil_two_step_oauth_setup_start', array( $this, 'handle_setup_start' ) );
		add_action( 'admin_post_muzzamil_two_step_oauth_start', array( $this, 'handle_login_start' ) );
		add_action( 'admin_post_nopriv_muzzamil_two_step_oauth_start', array( $this, 'handle_login_start' ) );
		add_action( 'admin_post_muzzamil_two_step_oauth_link_start', array( $this, 'handle_link_start' ) );
		add_action( 'admin_post_muzzamil_two_step_social_unlink', array( $this, 'handle_unlink' ) );
		add_action( 'admin_post_muzzamil_two_step_oauth_callback', array( $this, 'handle_callback' ) );
		add_action( 'admin_post_nopriv_muzzamil_two_step_oauth_callback', array( $this, 'handle_callback' ) );
		add_action( 'login_form', array( $this, 'render_login_buttons' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_assets' ) );
		add_filter( 'login_message', array( $this, 'login_message' ) );
	}

	/**
	 * Supported providers and their fixed endpoints/scopes.
	 *
	 * @return array
	 */
	public function providers() {
		return array(
			'google'    => array(
				'label'             => 'Google',
				'authorization_url' => 'https://accounts.google.com/o/oauth2/v2/auth',
				'token_url'         => 'https://oauth2.googleapis.com/token',
				'userinfo_url'      => 'https://openidconnect.googleapis.com/v1/userinfo',
				'scope'             => 'openid',
				'subject_field'     => 'sub',
				'pkce'              => true,
				'prompt'            => 'select_account',
				'credentials_url'   => 'https://console.cloud.google.com/apis/credentials',
			),
			'microsoft' => array(
				'label'             => 'Microsoft',
				'authorization_url' => 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
				'token_url'         => 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
				'userinfo_url'      => 'https://graph.microsoft.com/oidc/userinfo',
				'scope'             => 'openid profile',
				'subject_field'     => 'sub',
				'pkce'              => true,
				'prompt'            => 'select_account',
				'credentials_url'   => 'https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade',
			),
			'facebook'  => array(
				'label'             => 'Facebook',
				'authorization_url' => 'https://www.facebook.com/v26.0/dialog/oauth',
				'token_url'         => 'https://graph.facebook.com/v26.0/oauth/access_token',
				'userinfo_url'      => 'https://graph.facebook.com/v26.0/me?fields=id',
				'scope'             => 'public_profile',
				'subject_field'     => 'id',
				'pkce'              => false,
				'prompt'            => '',
				'credentials_url'   => 'https://developers.facebook.com/apps/',
			),
		);
	}

	/**
	 * Get list of provider keys linked to a WordPress user.
	 *
	 * @param int $user_id User ID.
	 * @return array
	 */
	public function get_user_linked_providers( $user_id ) {
		$linked = array();
		foreach ( array_keys( $this->providers() ) as $provider ) {
			$meta_key = $this->subject_meta_key( $provider );
			$subject  = get_user_meta( $user_id, $meta_key, true );
			if ( ! is_string( $subject ) || '' === $subject ) {
				$subject = get_user_meta( $user_id, '_two_factor_by_z_oauth_subject_' . sanitize_key( $provider ), true );
			}
			if ( is_string( $subject ) && '' !== $subject ) {
				$linked[] = $provider;
			}
		}
		return $linked;
	}

	/**
	 * Check whether a user has at least one linked social provider.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	public function has_linked_provider( $user_id ) {
		$linked = $this->get_user_linked_providers( $user_id );
		return ! empty( $linked );
	}

	/**
	 * Register administrator-only provider configuration.
	 */
	public function register_admin_menu() {
		add_submenu_page(
			Muzzamil_Two_Step_Login_Security::MENU_SLUG,
			__( 'Social Login Settings', 'muzzamil-two-step-login-security' ),
			__( 'Social Login', 'muzzamil-two-step-login-security' ),
			'manage_options',
			self::ADMIN_MENU_SLUG,
			array( $this, 'render_admin_settings' )
		);
	}

	/**
	 * Enqueue popup behavior and styles only on the WordPress login screen.
	 */
	public function enqueue_login_assets() {
		wp_enqueue_style(
			self::ADMIN_MENU_SLUG,
			MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/social-login.css',
			array(),
			(string) filemtime( MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR . 'assets/social-login.css' )
		);
		wp_enqueue_script(
			self::ADMIN_MENU_SLUG,
			MUZZAMIL_TWO_STEP_LOGIN_SECURITY_URL . 'assets/social-login.js',
			array(),
			(string) filemtime( MUZZAMIL_TWO_STEP_LOGIN_SECURITY_DIR . 'assets/social-login.js' ),
			true
		);

		if ( isset( $_GET['_zfa_nonce'], $_GET['zfa_relogin'], $_GET['provider'] )
			&& wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_zfa_nonce'] ) ), 'muzzamil_two_step_login_notice' )
			&& '1' === sanitize_text_field( wp_unslash( $_GET['zfa_relogin'] ) ) ) {
			$provider = sanitize_key( wp_unslash( $_GET['provider'] ) );
			if ( ! isset( $this->providers()[ $provider ] ) ) {
				return;
			}
			$custom_css = "
				body.login #loginform > p:not(.two-factor-by-z-relogin-sub):not(.two-factor-by-z-relogin-cancel):not(.two-factor-by-z-relogin-heading),
				body.login #loginform > .user-pass-wrap,
				body.login #loginform > .forgetmenot,
				body.login #loginform > .submit,
				body.login #loginform > .two-factor-by-z-login-field,
				body.login #nav,
				body.login .two-factor-by-z-social-login__divider,
				body.login .two-factor-by-z-social-login__note,
				body.login .two-factor-by-z-social-login__button:not(.two-factor-by-z-social-login__button--{$provider}) {
					display: none !important;
				}
				body.login .two-factor-by-z-social-login--single {
					margin: 15px 0 25px !important;
					text-align: center;
				}
				body.login .two-factor-by-z-relogin-heading {
					font-size: 16px;
					margin: 0 0 8px !important;
					color: #1d2327;
				}
				body.login .two-factor-by-z-relogin-sub {
					font-size: 13px;
					color: #50575e;
					margin: 0 0 20px !important;
					line-height: 1.5;
				}
				body.login .two-factor-by-z-social-login__button--hero {
					min-height: 48px !important;
					font-size: 16px !important;
					padding: 12px 20px !important;
					box-shadow: 0 2px 4px rgba(0,0,0,0.08);
				}
				body.login .two-factor-by-z-relogin-cancel {
					margin-top: 20px !important;
					font-size: 13px;
				}
			";
			wp_add_inline_style( self::ADMIN_MENU_SLUG, $custom_css );
		}
	}

	/**
	 * Show configured social providers under the normal login fields.
	 */
	public function render_login_buttons() {
		$providers = $this->providers();

		if ( isset( $_GET['_zfa_nonce'], $_GET['zfa_relogin'], $_GET['provider'] )
			&& wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_zfa_nonce'] ) ), 'muzzamil_two_step_login_notice' )
			&& '1' === sanitize_text_field( wp_unslash( $_GET['zfa_relogin'] ) ) ) {
			$relogin_provider = sanitize_key( wp_unslash( $_GET['provider'] ) );
			$details          = isset( $providers[ $relogin_provider ] ) ? $providers[ $relogin_provider ] : false;
			if ( $details ) {
				$url = add_query_arg(
					array(
						'action'   => 'muzzamil_two_step_oauth_start',
						'provider' => $relogin_provider,
						'_wpnonce' => wp_create_nonce( 'muzzamil_two_step_oauth_start' ),
					),
					admin_url( 'admin-post.php' )
				);
				echo '<div class="two-factor-by-z-social-login two-factor-by-z-social-login--single">';
				echo '<p class="two-factor-by-z-relogin-heading"><strong>' . esc_html__( 'Two-Factor Authentication Setup', 'muzzamil-two-step-login-security' ) . '</strong></p>';
				/* translators: %s: Provider label */
				echo '<p class="two-factor-by-z-relogin-sub">' . esc_html( sprintf( __( 'Sign in with %s to verify your setup and activate two-factor authentication.', 'muzzamil-two-step-login-security' ), $details['label'] ) ) . '</p>';
				echo '<a class="two-factor-by-z-social-login__button two-factor-by-z-social-login__button--' . esc_attr( $relogin_provider ) . ' two-factor-by-z-social-login__button--hero" href="' . esc_url( $url ) . '" data-two-factor-by-z-oauth>';
				echo '<span class="two-factor-by-z-social-login__mark" aria-hidden="true">' . esc_html( $this->provider_mark( $relogin_provider ) ) . '</span>';
				/* translators: %s: Provider label */
				echo '<span>' . esc_html( sprintf( __( 'Log in with %s', 'muzzamil-two-step-login-security' ), $details['label'] ) ) . '</span>';
				echo '</a>';
				echo '<p class="two-factor-by-z-relogin-cancel"><a href="' . esc_url( wp_login_url() ) . '">' . esc_html__( '← Return to standard login', 'muzzamil-two-step-login-security' ) . '</a></p>';
				echo '</div>';
				return;
			}
		}

		$enabled = array();
		foreach ( $providers as $provider => $details ) {
			if ( $this->get_provider_credentials( $provider ) ) {
				$enabled[ $provider ] = $details;
			}
		}

		if ( empty( $enabled ) ) {
			return;
		}

		echo '<div class="two-factor-by-z-social-login">';
		echo '<p class="two-factor-by-z-social-login__divider"><span>' . esc_html__( 'or sign in with', 'muzzamil-two-step-login-security' ) . '</span></p>';
		foreach ( $enabled as $provider => $details ) {
			$url = add_query_arg(
				array(
					'action'   => 'muzzamil_two_step_oauth_start',
					'provider' => $provider,
					'_wpnonce' => wp_create_nonce( 'muzzamil_two_step_oauth_start' ),
				),
				admin_url( 'admin-post.php' )
			);
			echo '<a class="two-factor-by-z-social-login__button two-factor-by-z-social-login__button--' . esc_attr( $provider ) . '" href="' . esc_url( $url ) . '" data-two-factor-by-z-oauth>';
			echo '<span class="two-factor-by-z-social-login__mark" aria-hidden="true">' . esc_html( $this->provider_mark( $provider ) ) . '</span>';
			/* translators: %s: Provider label */
			echo '<span>' . esc_html( sprintf( __( 'Continue with %s', 'muzzamil-two-step-login-security' ), $details['label'] ) ) . '</span>';
			echo '</a>';
		}
		echo '<p class="two-factor-by-z-social-login__note">' . esc_html__( 'A provider sign-in is an alternative to your WordPress password and authenticator code.', 'muzzamil-two-step-login-security' ) . '</p>';
		echo '</div>';
	}

	/**
	 * Show provider connection controls on the current account's settings page.
	 */
	public function render_account_settings() {
		$user_id    = get_current_user_id();
		$providers  = $this->providers();
		$notice_val = get_transient( self::SOCIAL_NOTICE_FLASH_PREFIX . $user_id );
		$notice     = is_string( $notice_val ) ? sanitize_key( $notice_val ) : '';
		if ( false !== $notice_val ) {
			delete_transient( self::SOCIAL_NOTICE_FLASH_PREFIX . $user_id );
		}
		$notices = array(
			'linked'      => array( 'success', __( 'Social account connected.', 'muzzamil-two-step-login-security' ) ),
			'unlinked'    => array( 'success', __( 'Social account disconnected.', 'muzzamil-two-step-login-security' ) ),
			'credentials' => array( 'error', __( 'The password or authenticator code was not accepted.', 'muzzamil-two-step-login-security' ) ),
			'error'       => array( 'error', __( 'The social account could not be connected or disconnected. Try again.', 'muzzamil-two-step-login-security' ) ),
			'conflict'    => array( 'error', __( 'That provider account is already connected to a different WordPress account, or this provider is already connected here. Disconnect it first to replace it.', 'muzzamil-two-step-login-security' ) ),
		);

		echo '<section class="two-factor-by-z__panel two-factor-by-z__social-account">';
		echo '<h2>' . esc_html__( 'Social sign-in', 'muzzamil-two-step-login-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Connect a Google, Microsoft, or Facebook account to sign in without entering your WordPress password or authenticator code. This is an alternate login method: the provider verifies the user, so this plugin’s TOTP step is not shown for that sign-in.', 'muzzamil-two-step-login-security' ) . '</p>';

		if ( isset( $notices[ $notice ] ) ) {
			$type = 'success' === $notices[ $notice ][0] ? 'success' : 'error';
			echo '<div class="notice notice-' . esc_attr( $type ) . ' inline"><p>' . esc_html( $notices[ $notice ][1] ) . '</p></div>';
		}

		if ( current_user_can( 'manage_options' ) ) {
			$settings_url = add_query_arg( 'page', self::ADMIN_MENU_SLUG, admin_url( 'admin.php' ) );
			echo '<p><a href="' . esc_url( $settings_url ) . '">' . esc_html__( 'Configure provider apps', 'muzzamil-two-step-login-security' ) . '</a></p>';
		}

		foreach ( $providers as $provider => $details ) {
			$meta_key = $this->subject_meta_key( $provider );
			$subject  = get_user_meta( $user_id, $meta_key, true );
			$enabled  = (bool) $this->get_provider_credentials( $provider );

			echo '<div class="two-factor-by-z__social-provider">';
			echo '<h3>' . esc_html( $details['label'] ) . '</h3>';
			if ( is_string( $subject ) && '' !== $subject ) {
				echo '<p>' . esc_html__( 'Connected to this WordPress account.', 'muzzamil-two-step-login-security' );
				if ( ! $enabled ) {
					echo ' ' . esc_html__( 'The site administrator has disabled this provider, so it cannot currently be used to sign in.', 'muzzamil-two-step-login-security' );
				}
				echo '</p>';
				$this->render_unlink_form( $provider, $details['label'], $user_id );
			} elseif ( $enabled ) {
				echo '<p>' . esc_html__( 'Connect the provider account you want to use for sign-in.', 'muzzamil-two-step-login-security' ) . '</p>';
				$this->render_link_form( $provider, $details['label'], $user_id );
			} else {
				echo '<p class="description">' . esc_html__( 'Not available yet. A site administrator must configure this provider first.', 'muzzamil-two-step-login-security' ) . '</p>';
			}
			echo '</div>';
		}

		echo '</section>';
	}

	/**
	 * Render the administrator provider configuration screen.
	 */
	public function render_admin_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to manage social login settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}

		$user_id    = get_current_user_id();
		$notice_val = get_transient( self::OAUTH_NOTICE_FLASH_PREFIX . $user_id );
		$notice     = is_string( $notice_val ) ? sanitize_key( $notice_val ) : '';
		if ( false !== $notice_val ) {
			delete_transient( self::OAUTH_NOTICE_FLASH_PREFIX . $user_id );
		}
		$notice_messages = array(
			'saved'      => array( 'success', __( 'Provider settings saved.', 'muzzamil-two-step-login-security' ) ),
			'incomplete' => array( 'error', __( 'Enter both a client ID and client secret for each provider you configure.', 'muzzamil-two-step-login-security' ) ),
			'encryption' => array( 'error', __( 'The provider secret could not be encrypted. Check that PHP OpenSSL supports AES-256-GCM.', 'muzzamil-two-step-login-security' ) ),
			'error'      => array( 'error', __( 'Provider settings could not be saved.', 'muzzamil-two-step-login-security' ) ),
		);
		$cfg_val         = get_transient( self::CONFIGURE_PROVIDER_FLASH_PREFIX . $user_id );
		$configuring     = is_string( $cfg_val ) ? sanitize_key( $cfg_val ) : '';
		if ( false !== $cfg_val ) {
			delete_transient( self::CONFIGURE_PROVIDER_FLASH_PREFIX . $user_id );
		}
		if ( '' !== $configuring && isset( $this->providers()[ $configuring ] ) ) {
			$cfg_label = $this->providers()[ $configuring ]['label'];
			echo '<div class="notice notice-info"><p>';
			printf(
				/* translators: %s: Provider name */
				esc_html__( 'Please enter your Client ID and Client Secret for %s below, then click "Save provider settings". Once saved, one-click setup will be immediately available.', 'muzzamil-two-step-login-security' ),
				'<strong>' . esc_html( $cfg_label ) . '</strong>'
			);
			echo '</p></div>';
		}

		$configs = $this->get_client_configs();

		echo '<div class="wrap">';
		echo '<h1>' . esc_html__( 'Social Login Settings', 'muzzamil-two-step-login-security' ) . '</h1>';
		echo '<p>' . esc_html__( 'Configure your site’s own OAuth apps here. These credentials belong to this WordPress site; the plugin author does not provide shared provider credentials.', 'muzzamil-two-step-login-security' ) . '</p>';
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Important:', 'muzzamil-two-step-login-security' ) . '</strong> ' . esc_html__( 'A linked social account is an alternative sign-in method and does not ask for this plugin’s TOTP code. Use provider accounts protected by strong authentication, and only connect accounts that belong to the WordPress user.', 'muzzamil-two-step-login-security' ) . '</p></div>';
		echo '<p>' . esc_html__( 'Create a Web application for each provider, add the exact callback URL shown below to its allowed redirect URIs, then enter the client ID and secret. The secret is encrypted in the WordPress database using the site’s authentication salt. Keep that salt backed up and keep this site on HTTPS.', 'muzzamil-two-step-login-security' ) . '</p>';

		if ( isset( $notice_messages[ $notice ] ) ) {
			$type = 'success' === $notice_messages[ $notice ][0] ? 'success' : 'error';
			echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . esc_html( $notice_messages[ $notice ][1] ) . '</p></div>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="muzzamil_two_step_save_oauth">';
		wp_nonce_field( 'muzzamil_two_step_save_oauth' );

		foreach ( $this->providers() as $provider => $details ) {
			$existing  = isset( $configs[ $provider ] ) && is_array( $configs[ $provider ] ) ? $configs[ $provider ] : array();
			$client_id = isset( $existing['client_id'] ) && is_string( $existing['client_id'] ) ? $existing['client_id'] : '';
			$ready     = (bool) $this->get_provider_credentials( $provider );
			$status    = $ready ? __( 'Enabled', 'muzzamil-two-step-login-security' ) : __( 'Not enabled', 'muzzamil-two-step-login-security' );
			$callback  = $this->callback_url( $provider );

			echo '<section class="two-factor-by-z__panel two-factor-by-z__oauth-provider">';
			echo '<h2>' . esc_html( $details['label'] ) . ' <span class="two-factor-by-z__oauth-status">' . esc_html( $status ) . '</span></h2>';
			echo '<p><label for="two-factor-by-z-' . esc_attr( $provider ) . '-client-id"><strong>' . esc_html__( 'Client ID', 'muzzamil-two-step-login-security' ) . '</strong></label><br>';
			echo '<input class="regular-text" type="text" id="two-factor-by-z-' . esc_attr( $provider ) . '-client-id" name="zfa_oauth[' . esc_attr( $provider ) . '][client_id]" value="' . esc_attr( $client_id ) . '" autocomplete="off"></p>';
			echo '<p><label for="two-factor-by-z-' . esc_attr( $provider ) . '-client-secret"><strong>' . esc_html__( 'Client secret', 'muzzamil-two-step-login-security' ) . '</strong></label><br>';
			echo '<input class="regular-text" type="password" id="two-factor-by-z-' . esc_attr( $provider ) . '-client-secret" name="zfa_oauth[' . esc_attr( $provider ) . '][client_secret]" value="" autocomplete="new-password">';
			echo '<span class="description">' . esc_html__( 'Leave blank to keep the saved secret.', 'muzzamil-two-step-login-security' ) . '</span></p>';
			echo '<p class="description">';
			/* translators: %s: Provider console name */
			$credentials_label = __( 'Need credentials? Open the %s developer console to create an OAuth app and copy the Client ID and Client Secret.', 'muzzamil-two-step-login-security' );
			$credentials_text  = sprintf( $credentials_label, $details['label'] );
			printf(
				'<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>',
				esc_url( $details['credentials_url'] ),
				esc_html( $credentials_text )
			);
			echo '</p>';
			echo '<p><strong>' . esc_html__( 'Authorized redirect URI', 'muzzamil-two-step-login-security' ) . '</strong><br><code class="two-factor-by-z__callback">' . esc_html( $callback ) . '</code></p>';
			echo '<p><label><input type="checkbox" name="zfa_remove[' . esc_attr( $provider ) . ']" value="1"> ' . esc_html__( 'Remove this provider’s credentials', 'muzzamil-two-step-login-security' ) . '</label></p>';
			echo '</section>';
		}

		submit_button( __( 'Save provider settings', 'muzzamil-two-step-login-security' ), 'primary' );
		echo '</form>';
		echo '<p><a href="' . esc_url( add_query_arg( 'page', Muzzamil_Two_Step_Login_Security::MENU_SLUG, admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'Back to Muzzamil Two-Step Login Security', 'muzzamil-two-step-login-security' ) . '</a></p>';
		echo '</div>';
	}

	/**
	 * Save provider client IDs and encrypted client secrets.
	 */
	public function handle_save_settings() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to manage social login settings.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_save_oauth' );

		$configs = $this->get_client_configs();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inputs are sanitized individually in the loop below.
		$submitted = isset( $_POST['zfa_oauth'] ) && is_array( $_POST['zfa_oauth'] ) ? wp_unslash( $_POST['zfa_oauth'] ) : array();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Handled and cast individually below.
		$remove = isset( $_POST['zfa_remove'] ) && is_array( $_POST['zfa_remove'] ) ? wp_unslash( $_POST['zfa_remove'] ) : array();

		foreach ( $this->providers() as $provider => $details ) {
			if ( isset( $remove[ $provider ] ) && '1' === (string) $remove[ $provider ] ) {
				unset( $configs[ $provider ] );
				continue;
			}

			$entry     = isset( $submitted[ $provider ] ) && is_array( $submitted[ $provider ] ) ? $submitted[ $provider ] : array();
			$client_id = isset( $entry['client_id'] ) && is_string( $entry['client_id'] )
				? sanitize_text_field( $entry['client_id'] )
				: '';
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Client secrets are credentials; sanitizing could corrupt them. They are validated below and stored encrypted.
			$client_secret = isset( $entry['client_secret'] ) && is_string( $entry['client_secret'] )
				? trim( $entry['client_secret'] )
				: '';
			if ( strlen( $client_id ) > 512 || strlen( $client_secret ) > 2048
				|| preg_match( '/[\x00-\x1f\x7f]/', $client_id . $client_secret ) ) {
				$this->redirect_to_oauth_settings( 'error' );
			}
			$existing     = isset( $configs[ $provider ] ) && is_array( $configs[ $provider ] ) ? $configs[ $provider ] : array();
			$saved_secret = isset( $existing['client_secret'] ) && is_array( $existing['client_secret'] )
				? $existing['client_secret']
				: false;

			if ( '' === $client_id && '' === $client_secret ) {
				continue;
			}
			if ( '' === $client_id ) {
				$this->redirect_to_oauth_settings( 'incomplete' );
			}

			if ( '' !== $client_secret ) {
				$saved_secret = $this->core->encrypt_secret( $client_secret );
				if ( false === $saved_secret ) {
					$this->redirect_to_oauth_settings( 'encryption' );
				}
			}
			if ( false === $saved_secret ) {
				$this->redirect_to_oauth_settings( 'incomplete' );
			}

			$configs[ $provider ] = array(
				'client_id'     => $client_id,
				'client_secret' => $saved_secret,
			);
		}

		update_option( self::CLIENT_OPTION, $configs, false );
		$this->redirect_to_oauth_settings( 'saved' );
	}

	/**
	 * Start the automatic 2FA setup for the currently authenticated user.
	 * If OAuth credentials are not yet configured and the user is an admin,
	 * render an inline credential form instead of silently erroring.
	 */
	public function handle_setup_start() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'Sign in to configure two-factor authentication.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_setup' );

		$provider = '';
		if ( isset( $_POST['provider'] ) && is_string( $_POST['provider'] ) ) {
			$provider = sanitize_key( wp_unslash( $_POST['provider'] ) );
		} elseif ( isset( $_GET['provider'] ) && is_string( $_GET['provider'] ) ) {
			$provider = sanitize_key( wp_unslash( $_GET['provider'] ) );
		}
		if ( ! isset( $this->providers()[ $provider ] ) ) {
			$this->redirect_to_account_notice( 'error' );
		}

		if ( ! $this->get_provider_credentials( $provider ) ) {
			if ( current_user_can( 'manage_options' ) ) {
				// Admin needs to configure credentials first — redirect cleanly to settings.
				set_transient( self::CONFIGURE_PROVIDER_FLASH_PREFIX . get_current_user_id(), $provider, 2 * MINUTE_IN_SECONDS );
				wp_safe_redirect(
					add_query_arg(
						'page',
						self::ADMIN_MENU_SLUG,
						admin_url( 'admin.php' )
					)
				);
				exit;
			}
			// Non-admin: site not configured yet.
			wp_die(
				esc_html__( 'This sign-in method has not been configured by the site administrator yet. Please contact your administrator or use the Manual Setup option.', 'muzzamil-two-step-login-security' ),
				esc_html__( 'Provider Not Configured', 'muzzamil-two-step-login-security' ),
				array(
					'response'  => 503,
					'back_link' => true,
				)
			);
		}

		$this->begin_provider_flow( $provider, 'setup', get_current_user_id() );
	}

	/**
	 * Start a public social login, with state and PKCE where supported.
	 */
	public function handle_login_start() {
		if ( is_user_logged_in() ) {
			wp_safe_redirect( admin_url() );
			exit;
		}
		if ( ! isset( $_GET['_wpnonce'] )
			|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ), 'muzzamil_two_step_oauth_start' ) ) {
			$this->redirect_to_login_error( 'failed' );
		}

		$provider = isset( $_GET['provider'] ) && is_string( $_GET['provider'] )
			? sanitize_key( wp_unslash( $_GET['provider'] ) )
			: '';
		if ( ! isset( $this->providers()[ $provider ] ) || ! $this->get_provider_credentials( $provider ) ) {
			$this->redirect_to_login_error( 'unavailable' );
		}

		$this->begin_provider_flow( $provider, 'login', 0 );
	}

	/**
	 * Re-authenticate an account owner before linking a provider.
	 */
	public function handle_link_start() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'Sign in to connect a provider account.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_link' );

		$provider = isset( $_POST['provider'] ) && is_string( $_POST['provider'] )
			? sanitize_key( wp_unslash( $_POST['provider'] ) )
			: '';
		if ( ! isset( $this->providers()[ $provider ] ) ) {
			$this->redirect_to_account_notice( 'error' );
		}

		if ( ! $this->get_provider_credentials( $provider ) ) {
			$this->redirect_to_account_notice( 'error' );
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords intentionally retain raw characters for wp_check_password().
		$password = isset( $_POST['zfa_password'] ) && is_string( $_POST['zfa_password'] ) ? (string) wp_unslash( $_POST['zfa_password'] ) : '';
		$code     = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) ) : '';
		if ( ! $this->core->verify_current_password_and_optional_factor( get_current_user_id(), $password, $code ) ) {
			$this->redirect_to_account_notice( 'credentials' );
		}

		$this->begin_provider_flow( $provider, 'link', get_current_user_id() );
	}

	/**
	 * Disconnect a social identity after re-authenticating the account owner.
	 */
	public function handle_unlink() {
		if ( ! is_user_logged_in() || ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'Sign in to disconnect a provider account.', 'muzzamil-two-step-login-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'muzzamil_two_step_unlink' );

		$provider = isset( $_POST['provider'] ) && is_string( $_POST['provider'] )
			? sanitize_key( wp_unslash( $_POST['provider'] ) )
			: '';
		if ( ! isset( $this->providers()[ $provider ] ) ) {
			$this->redirect_to_account_notice( 'error' );
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords intentionally retain raw characters for wp_check_password().
		$password = isset( $_POST['zfa_password'] ) && is_string( $_POST['zfa_password'] ) ? (string) wp_unslash( $_POST['zfa_password'] ) : '';
		$code     = isset( $_POST['zfa_code'] ) && is_string( $_POST['zfa_code'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['zfa_code'] ) ) ) : '';
		if ( ! $this->core->verify_current_password_and_optional_factor( get_current_user_id(), $password, $code ) ) {
			$this->redirect_to_account_notice( 'credentials' );
		}

		delete_user_meta( get_current_user_id(), $this->subject_meta_key( $provider ) );
		$this->redirect_to_account_notice( 'unlinked' );
	}

	/**
	 * Handle provider callback, exchange the code, and sign in or link.
	 */
	public function handle_callback() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- OAuth 2.0 callback is authenticated via 256-bit state, HttpOnly browser-bound state cookie, and single-use transient.
		$provider = isset( $_GET['provider'] ) && is_string( $_GET['provider'] ) ? sanitize_key( wp_unslash( $_GET['provider'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Verified below via has_valid_state_cookie() and state transient.
		$state = isset( $_GET['state'] ) && is_string( $_GET['state'] ) ? trim( sanitize_text_field( wp_unslash( $_GET['state'] ) ) ) : '';
		if ( ! isset( $this->providers()[ $provider ] ) || ! preg_match( '/^[a-f0-9]{64}$/', $state ) ) {
			$this->render_oauth_result(
				__( 'The social sign-in request could not be verified. Start again from the login page.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'failed' ) )
			);
		}

		if ( ! $this->has_valid_state_cookie( $state ) ) {
			$this->render_oauth_result(
				__( 'The browser could not verify this social sign-in request. Start again in the same browser window.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'failed' ) )
			);
		}

		$this->clear_state_cookie( $state );
		$transient_key = $this->state_transient_key( $state );
		$flow          = get_transient( $transient_key );
		delete_transient( $transient_key );
		if ( ! is_array( $flow ) || empty( $flow['provider'] ) || $flow['provider'] !== $provider || empty( $flow['mode'] ) ) {
			$this->render_oauth_result(
				__( 'This social sign-in request expired or was already used. Start again.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'failed' ) )
			);
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- State parameter and browser-bound cookie verify this OAuth callback request.
		if ( isset( $_GET['error'] ) || empty( $_GET['code'] ) ) {
			$this->render_oauth_result(
				__( 'Social sign-in was cancelled or did not complete.', 'muzzamil-two-step-login-security' ),
				$this->flow_error_url( $flow, 'failed' )
			);
		}

		if ( ( 'link' === $flow['mode'] || 'setup' === $flow['mode'] ) && ( ! is_user_logged_in() || get_current_user_id() !== (int) $flow['user_id'] ) ) {
			if ( ! empty( $flow['user_id'] ) ) {
				set_transient( Muzzamil_Two_Step_Login_Security::NOTICE_FLASH_PREFIX . (int) $flow['user_id'], 'error', 2 * MINUTE_IN_SECONDS );
			}
			$this->render_oauth_result(
				__( 'Your WordPress session expired before the provider account could be connected. Sign in again and restart setup.', 'muzzamil-two-step-login-security' ),
				admin_url( 'admin.php?page=' . Muzzamil_Two_Step_Login_Security::MENU_SLUG )
			);
		}
		if ( 'login' === $flow['mode'] && is_user_logged_in() ) {
			$this->render_oauth_result(
				__( 'You are already signed in to WordPress. Sign out before starting a different social login.', 'muzzamil-two-step-login-security' ),
				admin_url()
			);
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- State parameter and browser-bound cookie verify this OAuth callback request.
		$code = isset( $_GET['code'] ) && is_string( $_GET['code'] ) ? trim( sanitize_text_field( wp_unslash( $_GET['code'] ) ) ) : '';
		if ( '' === $code || strlen( $code ) > 4096 || ! $this->get_provider_credentials( $provider ) ) {
			$this->render_oauth_result(
				__( 'The provider response was invalid. Try again.', 'muzzamil-two-step-login-security' ),
				$this->flow_error_url( $flow, 'failed' )
			);
		}

		$subject = $this->fetch_provider_subject( $provider, $code, $flow );
		if ( ! is_string( $subject ) || '' === $subject ) {
			$this->render_oauth_result(
				__( 'The provider could not verify your account. Try again or use your WordPress sign-in.', 'muzzamil-two-step-login-security' ),
				$this->flow_error_url( $flow, 'failed' )
			);
		}

		if ( 'link' === $flow['mode'] || 'setup' === $flow['mode'] ) {
			$this->complete_account_link( $provider, $subject, (int) $flow['user_id'] );
			set_transient( Muzzamil_Two_Step_Login_Security::SETUP_SUCCESS_FLASH_PREFIX . (int) $flow['user_id'], sanitize_key( $provider ), 2 * MINUTE_IN_SECONDS );
			$this->render_oauth_result(
				__( 'Provider account connected.', 'muzzamil-two-step-login-security' ),
				add_query_arg(
					'page',
					Muzzamil_Two_Step_Login_Security::MENU_SLUG,
					admin_url( 'admin.php' )
				),
				true,
				isset( $flow['channel'] ) ? $flow['channel'] : ''
			);
		}

		if ( 'login' !== $flow['mode'] ) {
			$this->render_oauth_result(
				__( 'The social sign-in request was invalid. Start again.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'failed' ) )
			);
		}

		if ( $this->core->is_rate_limited( 0 ) ) {
			$this->render_oauth_result(
				__( 'Too many sign-in attempts. Wait a few minutes, then try again.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'rate_limited' ) )
			);
		}

		$user_ids = $this->find_users_for_subject( $provider, $subject );
		if ( 1 !== count( $user_ids ) ) {
			$this->core->record_failed_attempt( 0 );
			$this->render_oauth_result(
				__( 'This provider account is not connected to a WordPress account. Sign in normally, then connect it in Muzzamil Two-Step Login Security settings.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'unlinked' ) )
			);
		}

		$user = get_userdata( (int) $user_ids[0] );
		if ( ! $user || ( isset( $user->user_status ) && 0 !== (int) $user->user_status )
			|| ( is_multisite() && ! is_user_member_of_blog( $user->ID ) && ! is_super_admin( $user->ID ) ) ) {
			$this->core->record_failed_attempt( 0 );
			$this->render_oauth_result(
				__( 'The connected WordPress account could not be found. Contact the site administrator.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'unlinked' ) )
			);
		}

		if ( $this->core->is_rate_limited( $user->ID ) ) {
			$this->render_oauth_result(
				__( 'Too many sign-in attempts for this account. Wait a few minutes, then try again.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'rate_limited' ) )
			);
		}

		/*
		 * Sign in the pre-linked user through WordPress's standard wp_signon()
		 * pipeline so core and third-party authentication, spam, and lockout
		 * filters remain active.
		 */
		$signed_in = $this->sign_in_verified_user( $user );
		if ( is_wp_error( $signed_in ) || ! ( $signed_in instanceof WP_User ) ) {
			$this->core->record_failed_attempt( $user->ID );
			$this->core->record_failed_attempt( 0 );
			$this->render_oauth_result(
				__( 'Sign-in was blocked by site security rules or could not be completed. Try again or use standard WordPress login.', 'muzzamil-two-step-login-security' ),
				$this->core->login_redirect_url_with_notice( array( 'zfa_oauth_error' => 'failed' ) )
			);
		}

		$this->core->clear_failed_attempts( $user->ID );
		$this->core->clear_failed_attempts( 0 );

		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress core login redirect filter.
		$redirect = apply_filters( 'login_redirect', admin_url(), '', $signed_in );
		if ( ! is_string( $redirect ) || '' === $redirect ) {
			$redirect = admin_url();
		}
		$redirect = wp_validate_redirect( $redirect, admin_url() );
		$this->render_oauth_result(
			__( 'Sign-in successful.', 'muzzamil-two-step-login-security' ),
			$redirect,
			true,
			isset( $flow['channel'] ) ? $flow['channel'] : ''
		);
	}

	/**
	 * Sign in a verified, pre-linked user via WordPress's native wp_signon() API.
	 *
	 * @param WP_User $user Verified WordPress user matching the OAuth subject.
	 * @return WP_User|WP_Error
	 */
	private function sign_in_verified_user( WP_User $user ) {
		try {
			$token = bin2hex( random_bytes( 16 ) );
		} catch ( Exception $exception ) {
			return new WP_Error(
				'zfa_oauth_entropy_error',
				__( 'Unable to initialize a secure sign-in session.', 'muzzamil-two-step-login-security' )
			);
		}

		$expected_login = sanitize_user( $user->user_login );
		$auth_callback  = static function ( $existing, $username, $password ) use ( $user, $expected_login, $token ) {
			if ( is_wp_error( $existing ) ) {
				return $existing;
			}
			if ( $username !== $expected_login || ! is_string( $password ) || ! hash_equals( $token, $password ) ) {
				return $existing;
			}

			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Running standard WordPress core pre-login user validation filter.
			return apply_filters( 'wp_authenticate_user', $user, '' );
		};

		add_filter( 'authenticate', $auth_callback, 10, 3 );
		try {
			return wp_signon(
				array(
					'user_login'    => $user->user_login,
					'user_password' => $token,
					'remember'      => false,
				),
				is_ssl()
			);
		} finally {
			remove_filter( 'authenticate', $auth_callback, 10 );
		}
	}

	/**
	 * Append provider-related login messages.
	 *
	 * @param string $message Existing login message.
	 * @return string
	 */
	public function login_message( $message ) {
		if ( ! isset( $_GET['_zfa_nonce'] )
			|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['_zfa_nonce'] ) ), 'muzzamil_two_step_login_notice' ) ) {
			return $message;
		}

		if ( isset( $_GET['zfa_relogin'] ) && '1' === sanitize_text_field( wp_unslash( $_GET['zfa_relogin'] ) ) ) {
			$provider  = isset( $_GET['provider'] ) ? sanitize_key( wp_unslash( $_GET['provider'] ) ) : '';
			$providers = $this->providers();
			$label     = isset( $providers[ $provider ]['label'] ) ? $providers[ $provider ]['label'] : ucfirst( $provider );
			/* translators: %s: Provider label */
			$message .= '<p class="message notice notice-info">' . esc_html( sprintf( __( 'Two-factor setup: Click "Log in with %s" below to complete verification.', 'muzzamil-two-step-login-security' ), $label ) ) . '</p>';
		}

		$error    = isset( $_GET['zfa_oauth_error'] ) ? sanitize_key( wp_unslash( $_GET['zfa_oauth_error'] ) ) : '';
		$messages = array(
			'unavailable'  => __( 'That social sign-in provider is not configured on this site.', 'muzzamil-two-step-login-security' ),
			'unlinked'     => __( 'This social account is not connected to a WordPress user. Sign in normally, then connect it from Muzzamil Two-Step Login Security settings.', 'muzzamil-two-step-login-security' ),
			'rate_limited' => __( 'Too many sign-in attempts. Wait a few minutes, then try again.', 'muzzamil-two-step-login-security' ),
			'failed'       => __( 'Social sign-in did not complete. Try again or use your WordPress sign-in.', 'muzzamil-two-step-login-security' ),
		);
		if ( isset( $messages[ $error ] ) ) {
			$message .= '<p class="message">' . esc_html( $messages[ $error ] ) . '</p>';
		}
		return $message;
	}

	/**
	 * Render one account connection form.
	 *
	 * @param string $provider Provider key.
	 * @param string $label Provider label.
	 * @param int    $user_id WordPress user ID.
	 */
	private function render_link_form( $provider, $label, $user_id ) {
		$action_url = admin_url( 'admin-post.php' );
		echo '<form method="post" action="' . esc_url( $action_url ) . '" class="two-factor-by-z__social-form">';
		echo '<input type="hidden" name="action" value="muzzamil_two_step_oauth_link_start">';
		echo '<input type="hidden" name="provider" value="' . esc_attr( $provider ) . '">';
		wp_nonce_field( 'muzzamil_two_step_link' );
		echo '<p><label for="two-factor-by-z-link-password-' . esc_attr( $provider ) . '">' . esc_html__( 'Current WordPress password', 'muzzamil-two-step-login-security' ) . '</label><br>';
		echo '<input class="regular-text" id="two-factor-by-z-link-password-' . esc_attr( $provider ) . '" type="password" name="zfa_password" autocomplete="current-password" required></p>';

		if ( metadata_exists( 'user', $user_id, Muzzamil_Two_Step_Login_Security::META_SECRET ) ) {
			echo '<p><label for="two-factor-by-z-link-code-' . esc_attr( $provider ) . '">' . esc_html__( 'Authenticator or recovery code', 'muzzamil-two-step-login-security' ) . '</label><br>';
			echo '<input class="regular-text" id="two-factor-by-z-link-code-' . esc_attr( $provider ) . '" type="text" name="zfa_code" autocomplete="one-time-code" required></p>';
		}

		/* translators: %s: Provider label */
		submit_button( sprintf( __( 'Connect %s', 'muzzamil-two-step-login-security' ), $label ), 'secondary', 'submit', false );
		echo '</form>';
	}

	/**
	 * Render an unlink form for an existing provider association.
	 *
	 * @param string $provider Provider key.
	 * @param string $label Provider label.
	 * @param int    $user_id WordPress user ID.
	 */
	private function render_unlink_form( $provider, $label, $user_id ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="two-factor-by-z__social-form">';
		echo '<input type="hidden" name="action" value="muzzamil_two_step_social_unlink">';
		echo '<input type="hidden" name="provider" value="' . esc_attr( $provider ) . '">';
		wp_nonce_field( 'muzzamil_two_step_unlink' );
		echo '<p><label for="two-factor-by-z-unlink-password-' . esc_attr( $provider ) . '">' . esc_html__( 'Current WordPress password', 'muzzamil-two-step-login-security' ) . '</label><br>';
		echo '<input class="regular-text" id="two-factor-by-z-unlink-password-' . esc_attr( $provider ) . '" type="password" name="zfa_password" autocomplete="current-password" required></p>';

		if ( metadata_exists( 'user', $user_id, Muzzamil_Two_Step_Login_Security::META_SECRET ) ) {
			echo '<p><label for="two-factor-by-z-unlink-code-' . esc_attr( $provider ) . '">' . esc_html__( 'Authenticator or recovery code', 'muzzamil-two-step-login-security' ) . '</label><br>';
			echo '<input class="regular-text" id="two-factor-by-z-unlink-code-' . esc_attr( $provider ) . '" type="text" name="zfa_code" autocomplete="one-time-code" required></p>';
		}

		/* translators: %s: Provider label */
		submit_button( sprintf( __( 'Disconnect %s', 'muzzamil-two-step-login-security' ), $label ), 'delete', 'submit', false );
		echo '</form>';
	}

	/**
	 * Start the provider redirect and store single-use state/PKCE data.
	 *
	 * @param string $provider Provider key.
	 * @param string $mode login or link.
	 * @param int    $user_id Linking WordPress user, or zero for login.
	 */
	private function begin_provider_flow( $provider, $mode, $user_id ) {
		$details = isset( $this->providers()[ $provider ] ) ? $this->providers()[ $provider ] : false;
		$client  = $this->get_provider_credentials( $provider );
		if ( ! $details || ! $client || ! $this->core->encryption_available() ) {
			if ( 'link' === $mode || 'setup' === $mode ) {
				$this->redirect_to_account_notice( 'error' );
			}
			$this->redirect_to_login_error( 'unavailable' );
		}

		try {
			$state    = bin2hex( random_bytes( 32 ) );
			$verifier = $this->base64url_encode( random_bytes( 32 ) );
		} catch ( Exception $exception ) {
			if ( 'link' === $mode || 'setup' === $mode ) {
				$this->redirect_to_account_notice( 'error' );
			}
			$this->redirect_to_login_error( 'failed' );
		}

		$channel = '';
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- UI routing token only; OAuth security is enforced by state, browser-bound cookie, and PKCE.
		if ( isset( $_REQUEST['zfa_ch'] ) && is_string( $_REQUEST['zfa_ch'] ) ) {
			$candidate = sanitize_text_field( wp_unslash( $_REQUEST['zfa_ch'] ) );
			if ( preg_match( '/^[a-f0-9]{32}$/', $candidate ) ) {
				$channel = $candidate;
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		$flow = array(
			'provider'      => $provider,
			'mode'          => $mode,
			'user_id'       => (int) $user_id,
			'code_verifier' => $verifier,
			'channel'       => $channel,
		);
		set_transient( $this->state_transient_key( $state ), $flow, 10 * MINUTE_IN_SECONDS );
		if ( ! $this->set_state_cookie( $state ) ) {
			delete_transient( $this->state_transient_key( $state ) );
			if ( 'link' === $mode || 'setup' === $mode ) {
				$this->redirect_to_account_notice( 'error' );
			}
			$this->redirect_to_login_error( 'failed' );
		}

		$params = array(
			'client_id'     => $client['client_id'],
			'redirect_uri'  => $this->callback_url( $provider ),
			'response_type' => 'code',
			'scope'         => $details['scope'],
			'state'         => $state,
		);

		if ( $details['pkce'] ) {
			$params['code_challenge']        = $this->base64url_encode( hash( 'sha256', $verifier, true ) );
			$params['code_challenge_method'] = 'S256';
		}
		if ( '' !== $details['prompt'] ) {
			$params['prompt'] = $details['prompt'];
		}
		if ( 'facebook' === $provider ) {
			$params['display'] = 'popup';
		}

		$authorization_url = add_query_arg( $params, $details['authorization_url'] );
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- External OAuth provider authorization endpoint (Google, Microsoft, Facebook).
		wp_redirect( $authorization_url, 302, 'Muzzamil Two-Step Login Security' );
		exit;
	}

	/**
	 * Exchange an authorization code and fetch only the stable provider subject.
	 *
	 * @param string $provider Provider key.
	 * @param string $code Authorization code.
	 * @param array  $flow State data.
	 * @return string|false
	 */
	private function fetch_provider_subject( $provider, $code, $flow ) {
		$details = $this->providers()[ $provider ];
		$client  = $this->get_provider_credentials( $provider );
		if ( ! $client || empty( $flow['code_verifier'] ) ) {
			return false;
		}

		$token_params = array(
			'client_id'     => $client['client_id'],
			'client_secret' => $client['client_secret'],
			'redirect_uri'  => $this->callback_url( $provider ),
			'grant_type'    => 'authorization_code',
			'code'          => $code,
		);
		if ( $details['pkce'] ) {
			$token_params['code_verifier'] = $flow['code_verifier'];
		}

		$response = wp_remote_post(
			$details['token_url'],
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'headers'     => array( 'Accept' => 'application/json' ),
				'body'        => $token_params,
			)
		);

		$token_data = $this->decode_successful_response( $response );
		if ( ! is_array( $token_data ) || empty( $token_data['access_token'] ) || ! is_string( $token_data['access_token'] ) ) {
			return false;
		}

		$profile      = wp_remote_get(
			$details['userinfo_url'],
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'headers'     => array(
					'Accept'        => 'application/json',
					'Authorization' => 'Bearer ' . $token_data['access_token'],
				),
			)
		);
		$profile_data = $this->decode_successful_response( $profile );
		$field        = $details['subject_field'];
		if ( ! is_array( $profile_data ) || ! isset( $profile_data[ $field ] ) || ! is_scalar( $profile_data[ $field ] ) ) {
			return false;
		}

		$subject = trim( (string) $profile_data[ $field ] );
		if ( '' === $subject || strlen( $subject ) > 255 || preg_match( '/[\x00-\x1f\x7f]/', $subject ) ) {
			return false;
		}
		return $subject;
	}

	/**
	 * Decode a successful JSON response without exposing provider error details.
	 *
	 * @param array|WP_Error $response HTTP response.
	 * @return array|false
	 */
	private function decode_successful_response( $response ) {
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return false;
		}
		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );
		return is_array( $decoded ) ? $decoded : false;
	}

	/**
	 * Connect a provider subject to one already-authenticated WordPress user.
	 *
	 * @param string $provider Provider key.
	 * @param string $subject Provider's stable subject identifier.
	 * @param int    $user_id Current WordPress user ID.
	 */
	private function complete_account_link( $provider, $subject, $user_id ) {
		$meta_key        = $this->subject_meta_key( $provider );
		$current_subject = get_user_meta( $user_id, $meta_key, true );
		$matches         = $this->find_users_for_subject( $provider, $subject );

		if ( ( is_string( $current_subject ) && '' !== $current_subject && $current_subject !== $subject )
			|| ( ! empty( $matches ) && ( 1 !== count( $matches ) || (int) $matches[0] !== $user_id ) ) ) {
			$this->render_oauth_result(
				__( 'This provider account is already connected elsewhere, or another provider account is already connected here. Disconnect the existing link first.', 'muzzamil-two-step-login-security' ),
				$this->flow_error_url(
					array( 'mode' => 'link' ),
					'conflict'
				)
			);
		}

		update_user_meta( $user_id, $meta_key, $subject );
		$saved_subject = get_user_meta( $user_id, $meta_key, true );
		if ( ! is_string( $saved_subject ) || $saved_subject !== $subject ) {
			$this->render_oauth_result(
				__( 'The provider account could not be saved to this WordPress account. Try again.', 'muzzamil-two-step-login-security' ),
				$this->flow_error_url( array( 'mode' => 'link' ), 'failed' )
			);
		}
	}

	/**
	 * Find matching WordPress users by provider-specific subject, never by email.
	 *
	 * @param string $provider Provider key.
	 * @param string $subject Provider subject.
	 * @return int[]
	 */
	private function find_users_for_subject( $provider, $subject ) {
		// phpcs:disable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Looking up account by unique provider subject ID.
		$users = get_users(
			array(
				'meta_key'   => $this->subject_meta_key( $provider ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Direct indexed key lookup.
				'meta_value' => $subject,                             // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Subject ID match.
				'number'     => 2,
				'fields'     => 'ID',
			)
		);
		// phpcs:enable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value

		if ( empty( $users ) ) {
			// Backward compatibility with legacy meta key.
			// phpcs:disable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value
			$users = get_users(
				array(
					'meta_key'   => '_two_factor_by_z_subject_' . sanitize_key( $provider ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'meta_value' => $subject,                                                 // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
					'number'     => 2,
					'fields'     => 'ID',
				)
			);
			// phpcs:enable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value
		}

		return is_array( $users ) ? array_map( 'intval', $users ) : array();
	}

	/**
	 * Get validated and decrypted credentials for a configured provider.
	 *
	 * @param string $provider Provider key.
	 * @return array|false
	 */
	public function get_provider_credentials( $provider ) {
		$provider_upper = strtoupper( sanitize_key( $provider ) );
		$const_id       = 'MUZZAMIL_' . $provider_upper . '_CLIENT_ID';
		$const_secret   = 'MUZZAMIL_' . $provider_upper . '_CLIENT_SECRET';
		if ( ! ( defined( $const_id ) && defined( $const_secret ) ) ) {
			$const_id     = 'ZFA_' . $provider_upper . '_CLIENT_ID';
			$const_secret = 'ZFA_' . $provider_upper . '_CLIENT_SECRET';
		}

		if ( defined( $const_id ) && defined( $const_secret ) && constant( $const_id ) && constant( $const_secret ) ) {
			return array(
				'client_id'     => (string) constant( $const_id ),
				'client_secret' => (string) constant( $const_secret ),
			);
		}

		$providers = $this->providers();
		$configs   = $this->get_client_configs();
		if ( ! isset( $providers[ $provider ], $configs[ $provider ] ) || ! is_array( $configs[ $provider ] ) ) {
			return false;
		}
		$config = $configs[ $provider ];
		if ( empty( $config['client_id'] ) || ! is_string( $config['client_id'] ) || empty( $config['client_secret'] ) || ! is_array( $config['client_secret'] ) ) {
			return false;
		}

		$secret = $this->core->decrypt_secret( $config['client_secret'] );
		if ( ! is_string( $secret ) || '' === $secret ) {
			return false;
		}

		return array(
			'client_id'     => $config['client_id'],
			'client_secret' => $secret,
		);
	}

	/**
	 * Read stored provider settings.
	 *
	 * @return array
	 */
	private function get_client_configs() {
		$configs = get_option( self::CLIENT_OPTION, array() );
		return is_array( $configs ) ? $configs : array();
	}

	/**
	 * Build a provider-specific callback URL.
	 *
	 * @param string $provider Provider key.
	 * @return string
	 */
	public function callback_url( $provider ) {
		return add_query_arg(
			array(
				'action'   => 'muzzamil_two_step_oauth_callback',
				'provider' => $provider,
			),
			admin_url( 'admin-post.php' )
		);
	}

	/**
	 * Construct provider-specific user metadata key.
	 *
	 * @param string $provider Provider key.
	 * @return string
	 */
	private function subject_meta_key( $provider ) {
		return '_muzzamil_two_step_subject_' . sanitize_key( $provider );
	}

	/**
	 * Build an opaque transient key for the one-time OAuth state.
	 *
	 * @param string $state Random state value.
	 * @return string
	 */
	private function state_transient_key( $state ) {
		return self::STATE_PREFIX . hash( 'sha256', $state );
	}

	/**
	 * Bind state to this browser to prevent login-CSRF and callback injection.
	 *
	 * @param string $state Random OAuth state.
	 * @return bool Whether the HttpOnly cookie was set.
	 */
	private function set_state_cookie( $state ) {
		$name   = $this->state_cookie_name( $state );
		$path   = defined( 'COOKIEPATH' ) && is_string( COOKIEPATH ) && '' !== COOKIEPATH ? COOKIEPATH : '/';
		$domain = defined( 'COOKIE_DOMAIN' ) && is_string( COOKIE_DOMAIN ) ? COOKIE_DOMAIN : '';
		return setcookie(
			$name,
			hash( 'sha256', $state ),
			array(
				'expires'  => time() + 10 * MINUTE_IN_SECONDS,
				'path'     => $path,
				'domain'   => $domain,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Validate the browser-binding cookie for an OAuth callback.
	 *
	 * @param string $state Callback state.
	 * @return bool
	 */
	private function has_valid_state_cookie( $state ) {
		$name = $this->state_cookie_name( $state );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw cookie hash binding compared via hash_equals.
		if ( ! isset( $_COOKIE[ $name ] ) || ! is_string( $_COOKIE[ $name ] ) ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw cookie hash binding compared via hash_equals.
		$binding = wp_unslash( $_COOKIE[ $name ] );
		return is_string( $binding ) && hash_equals( hash( 'sha256', $state ), $binding );
	}

	/**
	 * Expire this flow's browser-binding cookie.
	 *
	 * @param string $state OAuth state.
	 */
	private function clear_state_cookie( $state ) {
		$name   = $this->state_cookie_name( $state );
		$path   = defined( 'COOKIEPATH' ) && is_string( COOKIEPATH ) && '' !== COOKIEPATH ? COOKIEPATH : '/';
		$domain = defined( 'COOKIE_DOMAIN' ) && is_string( COOKIE_DOMAIN ) ? COOKIE_DOMAIN : '';
		setcookie(
			$name,
			'',
			array(
				'expires'  => time() - HOUR_IN_SECONDS,
				'path'     => $path,
				'domain'   => $domain,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Get a per-flow cookie name so separate browser tabs do not collide.
	 *
	 * @param string $state OAuth state.
	 * @return string
	 */
	private function state_cookie_name( $state ) {
		return 'muzzamil_two_step_oauth_' . substr( hash( 'sha256', $state ), 0, 24 );
	}

	/**
	 * Encode bytes as unpadded base64url for OAuth PKCE.
	 *
	 * @param string $bytes Binary value.
	 * @return string
	 */
	private function base64url_encode( $bytes ) {
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- PKCE requires base64url encoding of the code verifier and challenge.
		return rtrim( strtr( base64_encode( $bytes ), '+/', '-_' ), '=' );
	}

	/**
	 * Render the safe local result page used to close an OAuth popup.
	 *
	 * @param string $message     User-facing result.
	 * @param string $destination Local WordPress URL.
	 * @param bool   $success     Whether the OAuth flow succeeded.
	 * @param string $channel     Optional opener-tab channel token.
	 */
	private function render_oauth_result( $message, $destination, $success = false, $channel = '' ) {
		nocache_headers();
		status_header( 200 );
		header( 'Content-Type: text/html; charset=UTF-8' );
		$destination = wp_validate_redirect( esc_url_raw( $destination ), admin_url() );
		$channel     = preg_match( '/^[a-f0-9]{32}$/', (string) $channel ) ? $channel : '';

		$title = $success
			? __( 'Congratulations!', 'muzzamil-two-step-login-security' )
			: __( 'Sign-in did not complete', 'muzzamil-two-step-login-security' );

		wp_register_script( 'muzzamil-oauth-popup-close', false, array(), MUZZAMIL_TWO_STEP_LOGIN_SECURITY_VERSION, true );
		wp_enqueue_script( 'muzzamil-oauth-popup-close' );
		$script = sprintf(
			'var target=%s,channel=%s,success=%s,isPopup=(window.name===%s);'
			. 'function notify(){if(channel&&window.BroadcastChannel){try{var c=new BroadcastChannel("muzzamil_two_step_oauth");c.postMessage({channel:channel,destination:target,success:success});c.close();}catch(e){}}if(window.opener&&!window.opener.closed){try{window.opener.location.href=target;}catch(e){}}}'
			. 'function finish(){try{window.close();}catch(e){}setTimeout(function(){if(!window.closed){window.location.href=target;}},400);}'
			. 'if(isPopup){notify();var left=%d,el=document.getElementById("zfa-countdown");var t=setInterval(function(){left--;if(el){el.textContent=left>0?left:"";}if(left<=0){clearInterval(t);finish();}},1000);}else if(window.opener&&!window.opener.closed){notify();finish();}else{window.location.href=target;}',
			wp_json_encode( $destination ),
			wp_json_encode( $channel ),
			$success ? 'true' : 'false',
			wp_json_encode( 'two-factor-by-z-social-login' ),
			$success ? 3 : 2
		);
		wp_add_inline_script( 'muzzamil-oauth-popup-close', $script );

		echo '<!doctype html><html><head><meta charset="UTF-8">';
		echo '<meta name="viewport" content="width=device-width, initial-scale=1"><title>' . esc_html( $title ) . '</title>';
		echo '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(120deg,#1d2b53,#2b3a8f 55%,#4a3aff);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}main{background:#fff;border-radius:16px;padding:40px 44px;max-width:400px;width:90%;text-align:center;box-shadow:0 16px 48px rgba(0,0,0,.3);}h1{margin:0 0 10px;font-size:24px;color:#1d2327;}p{margin:0 0 18px;color:#50575e;font-size:15px;line-height:1.6;}.icon{width:64px;height:64px;margin:0 auto 16px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:34px;color:#fff;font-weight:700;}.icon.ok{background:linear-gradient(135deg,#00a32a,#008a20);}.icon.err{background:linear-gradient(135deg,#d63638,#b32d2e);}.count{display:inline-block;min-width:30px;height:30px;line-height:30px;border-radius:50%;background:#4a3aff;color:#fff;font-weight:700;margin-left:6px;vertical-align:middle;}a{color:#4a3aff;}</style>';
		echo '</head><body><main>';
		echo '<div class="icon ' . ( $success ? 'ok' : 'err' ) . '">' . ( $success ? '&#10003;' : '!' ) . '</div>';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		echo '<p>' . esc_html( $message ) . '</p>';
		echo '<p>' . esc_html( $success ? __( 'Redirecting in', 'muzzamil-two-step-login-security' ) : __( 'Closing in', 'muzzamil-two-step-login-security' ) )
		. ' <span class="count" id="zfa-countdown">' . ( $success ? '3' : '2' ) . '</span></p>';
		echo '<noscript><p><a href="' . esc_url( $destination ) . '">' . esc_html__( 'Continue', 'muzzamil-two-step-login-security' ) . '</a></p></noscript>';
		wp_print_scripts( 'muzzamil-oauth-popup-close' );
		echo '</main></body></html>';
		exit;
	}

	/**
	 * Choose a local return URL for an OAuth error, based only on stored state.
	 *
	 * @param array  $flow OAuth state.
	 * @param string $error Error code.
	 * @return string
	 */
	private function flow_error_url( $flow, $error ) {
		if ( isset( $flow['mode'] ) && ( 'link' === $flow['mode'] || 'setup' === $flow['mode'] ) ) {
			if ( ! empty( $flow['user_id'] ) ) {
				set_transient(
					self::SOCIAL_NOTICE_FLASH_PREFIX . (int) $flow['user_id'],
					'conflict' === $error ? 'conflict' : 'error',
					2 * MINUTE_IN_SECONDS
				);
			}
			return add_query_arg( 'page', Muzzamil_Two_Step_Login_Security::MENU_SLUG, admin_url( 'admin.php' ) );
		}
		return $this->core->login_redirect_url_with_notice(
			array( 'zfa_oauth_error' => 'unlinked' === $error ? 'unlinked' : 'failed' )
		);
	}

	/**
	 * Redirect to the local account settings screen after a link action.
	 *
	 * @param string $notice Notice key.
	 */
	private function redirect_to_account_notice( $notice ) {
		set_transient( self::SOCIAL_NOTICE_FLASH_PREFIX . get_current_user_id(), sanitize_key( $notice ), 2 * MINUTE_IN_SECONDS );
		$url = add_query_arg(
			'page',
			Muzzamil_Two_Step_Login_Security::MENU_SLUG,
			admin_url( 'admin.php' )
		);
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Redirect to login with a whitelisted social sign-in notice.
	 *
	 * @param string $error Error key.
	 */
	private function redirect_to_login_error( $error ) {
		$url = $this->core->login_redirect_url_with_notice(
			array( 'zfa_oauth_error' => sanitize_key( $error ) )
		);
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Redirect to the provider settings page with a whitelisted notice.
	 *
	 * @param string $notice Notice key.
	 */
	private function redirect_to_oauth_settings( $notice ) {
		set_transient( self::OAUTH_NOTICE_FLASH_PREFIX . get_current_user_id(), sanitize_key( $notice ), 2 * MINUTE_IN_SECONDS );
		$url = add_query_arg(
			'page',
			self::ADMIN_MENU_SLUG,
			admin_url( 'admin.php' )
		);
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Small text marks avoid remote image dependencies on the login screen.
	 *
	 * @param string $provider Provider key.
	 * @return string
	 */
	public function provider_mark( $provider ) {
		$marks = array(
			'google'    => 'G',
			'microsoft' => 'M',
			'facebook'  => 'f',
		);
		return isset( $marks[ $provider ] ) ? $marks[ $provider ] : '';
	}
}
