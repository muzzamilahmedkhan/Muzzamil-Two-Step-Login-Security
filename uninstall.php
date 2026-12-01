<?php
/**
 * Uninstall handler for Muzzamil Two-Step Login Security.
 *
 * Removes the plugin's options, per-user metadata, and transients so no
 * two-step secrets or OAuth credentials remain in the database.
 *
 * @package Muzzamil_Two_Step_Login_Security
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

// Provider OAuth client configuration (client IDs and encrypted secrets).
delete_option( 'muzzamil_two_step_oauth_clients' );

// Per-user two-step metadata: encrypted TOTP secret, pending enrollment,
// last-used TOTP step, recovery code hashes, and social provider subjects.
// Includes the legacy "two_factor_by_z" key prefix used by earlier releases.
$usermeta_prefixes = array(
	'_muzzamil_two_step_',
	'_two_factor_by_z_',
);

foreach ( $usermeta_prefixes as $prefix ) {
	$pattern = $wpdb->esc_like( $prefix ) . '%';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup must remove every user's meta rows; no API exists for wildcard meta_key deletion.
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s", $pattern ) );
}

// Transients: activation redirect, OAuth state, rate-limit counters, and
// one-time notice/recovery flashes. Transient rows live in wp_options with
// an "_transient_" / "_transient_timeout_" prefix.
$transient_prefixes = array(
	'muzzamil_two_step_',
	'two_factor_by_z_',
	'zfa_attempt_',
	'muzzamil_two_step_activation_redirect',
	'_muzzamil_two_step_activation_redirect',
);

foreach ( $transient_prefixes as $prefix ) {
	$pattern         = $wpdb->esc_like( '_transient_' . $prefix ) . '%';
	$timeout_pattern = $wpdb->esc_like( '_transient_timeout_' . $prefix ) . '%';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Wildcard transient cleanup has no core API.
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$pattern,
			$timeout_pattern
		)
	);
}
