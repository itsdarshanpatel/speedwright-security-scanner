<?php
/**
 * Security checks.
 *
 * @package WP_Security_Hardening_Scanner
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Read-only diagnostic queries (COUNT/SIZE) on core tables; results are not cacheable and values are fixed strings.
// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared

/**
 * List of checks: section, id, title, callback.
 *
 * @return array
 */
function dpshs_checks() {
	$s_core  = __( 'WordPress, PHP and updates', 'speedwright-security-scanner' );
	$s_conf  = __( 'Configuration', 'speedwright-security-scanner' );
	$s_users = __( 'Users and access', 'speedwright-security-scanner' );
	$s_files = __( 'Files and exposure', 'speedwright-security-scanner' );
	$s_live  = __( 'Live checks (this site as a visitor sees it)', 'speedwright-security-scanner' );
	return array(
		array( $s_core, 'core', __( 'WordPress core version', 'speedwright-security-scanner' ), 'dpshs_check_core' ),
		array( $s_core, 'plugins_upd', __( 'Plugin and theme updates', 'speedwright-security-scanner' ), 'dpshs_check_updates' ),
		array( $s_core, 'php', __( 'PHP version', 'speedwright-security-scanner' ), 'dpshs_check_php' ),
		array( $s_core, 'autoupd', __( 'Automatic security updates', 'speedwright-security-scanner' ), 'dpshs_check_autoupdates' ),
		array( $s_core, 'unused', __( 'Unused plugins and themes', 'speedwright-security-scanner' ), 'dpshs_check_unused' ),
		array( $s_conf, 'https', __( 'HTTPS', 'speedwright-security-scanner' ), 'dpshs_check_https' ),
		array( $s_conf, 'debug', __( 'Debug mode', 'speedwright-security-scanner' ), 'dpshs_check_debug' ),
		array( $s_conf, 'fileedit', __( 'Dashboard file editor', 'speedwright-security-scanner' ), 'dpshs_check_file_editor' ),
		array( $s_conf, 'salts', __( 'Security keys and salts', 'speedwright-security-scanner' ), 'dpshs_check_salts' ),
		array( $s_conf, 'prefix', __( 'Database table prefix', 'speedwright-security-scanner' ), 'dpshs_check_prefix' ),
		array( $s_conf, 'register', __( 'User registration', 'speedwright-security-scanner' ), 'dpshs_check_registration' ),
		array( $s_conf, 'xmlrpc', __( 'XML-RPC', 'speedwright-security-scanner' ), 'dpshs_check_xmlrpc' ),
		array( $s_users, 'adminuser', __( 'Username "admin"', 'speedwright-security-scanner' ), 'dpshs_check_admin_user' ),
		array( $s_users, 'admins', __( 'Number of administrators', 'speedwright-security-scanner' ), 'dpshs_check_admin_count' ),
		array( $s_files, 'wpconfig', __( 'wp-config.php permissions', 'speedwright-security-scanner' ), 'dpshs_check_wpconfig_perms' ),
		array( $s_files, 'readme', __( 'Version-revealing files', 'speedwright-security-scanner' ), 'dpshs_check_readme' ),
		array( $s_files, 'uploads_php', __( 'PHP files inside uploads', 'speedwright-security-scanner' ), 'dpshs_check_uploads_php' ),
		array( $s_files, 'checksums', __( 'WordPress core file integrity', 'speedwright-security-scanner' ), 'dpshs_check_checksums' ),
		array( $s_live, 'headers', __( 'Security headers', 'speedwright-security-scanner' ), 'dpshs_check_headers' ),
		array( $s_live, 'restusers', __( 'Public user list (REST API)', 'speedwright-security-scanner' ), 'dpshs_check_rest_users' ),
		array( $s_live, 'authorenum', __( 'Username discovery via ?author=1', 'speedwright-security-scanner' ), 'dpshs_check_author_enum' ),
		array( $s_live, 'debuglog', __( 'Public debug.log', 'speedwright-security-scanner' ), 'dpshs_check_debug_log' ),
		array( $s_live, 'dirlist', __( 'Directory listing in uploads', 'speedwright-security-scanner' ), 'dpshs_check_dir_listing' ),
	);
}

/**
 * Core version.
 */
function dpshs_check_core() {
	global $wp_version;
	$title = __( 'WordPress core version', 'speedwright-security-scanner' );
	if ( ! function_exists( 'get_core_updates' ) ) {
		require_once ABSPATH . 'wp-admin/includes/update.php';
	}
	$updates = function_exists( 'get_core_updates' ) ? get_core_updates( array( 'dismissed' => false ) ) : array();
	$newer   = '';
	if ( is_array( $updates ) ) {
		foreach ( $updates as $u ) {
			if ( isset( $u->response, $u->current ) && 'upgrade' === $u->response && version_compare( $u->current, $wp_version, '>' ) ) {
				$newer = $u->current;
				break;
			}
		}
	}
	if ( '' !== $newer ) {
		return dpshs_result(
			'core',
			'fail',
			$title,
			/* translators: 1: installed version, 2: new version */
			sprintf( __( 'You run %1$s and %2$s is available.', 'speedwright-security-scanner' ), esc_html( $wp_version ), esc_html( $newer ) ),
			__( 'Take a backup, then update from <strong>Dashboard &rarr; Updates</strong>.', 'speedwright-security-scanner' ),
			3
		);
	}
	return dpshs_result(
		'core',
		'pass',
		$title,
		/* translators: %s: version */
		sprintf( __( 'Version %s, no newer version reported.', 'speedwright-security-scanner' ), esc_html( $wp_version ) ),
		'',
		3
	);
}

/**
 * Plugin and theme updates.
 */
function dpshs_check_updates() {
	$title = __( 'Plugin and theme updates', 'speedwright-security-scanner' );
	$p     = get_site_transient( 'update_plugins' );
	$t     = get_site_transient( 'update_themes' );
	$pn    = ( is_object( $p ) && ! empty( $p->response ) && is_array( $p->response ) ) ? count( $p->response ) : 0;
	$tn    = ( is_object( $t ) && ! empty( $t->response ) && is_array( $t->response ) ) ? count( $t->response ) : 0;
	if ( 0 === $pn && 0 === $tn ) {
		return dpshs_result( 'plugins_upd', 'pass', $title, __( 'All plugins and themes are up to date.', 'speedwright-security-scanner' ), '', 3 );
	}
	return dpshs_result(
		'plugins_upd',
		$pn + $tn >= 5 ? 'fail' : 'warn',
		$title,
		/* translators: 1: number of plugins, 2: number of themes */
		sprintf( __( '%1$d plugin update(s) and %2$d theme update(s) are waiting.', 'speedwright-security-scanner' ), $pn, $tn ),
		__( 'Outdated plugins are the most common way sites get hacked. Update them from <strong>Dashboard &rarr; Updates</strong>, or turn on auto-updates for trusted plugins.', 'speedwright-security-scanner' ),
		3
	);
}

/**
 * PHP version.
 */
function dpshs_check_php() {
	$title = __( 'PHP version', 'speedwright-security-scanner' );
	$v     = PHP_VERSION;
	if ( version_compare( $v, '8.1', '<' ) ) {
		return dpshs_result(
			'php',
			version_compare( $v, '7.4', '<' ) ? 'fail' : 'warn',
			$title,
			/* translators: %s: PHP version */
			sprintf( __( 'Your server runs PHP %s, which no longer receives security fixes.', 'speedwright-security-scanner' ), esc_html( $v ) ),
			__( 'Ask your host to switch the site to PHP 8.2 or newer (test on a staging copy first).', 'speedwright-security-scanner' ),
			3
		);
	}
	/* translators: %s: PHP version */
	return dpshs_result( 'php', 'pass', $title, sprintf( __( 'PHP %s.', 'speedwright-security-scanner' ), esc_html( $v ) ), '', 3 );
}

/**
 * Auto updates.
 */
function dpshs_check_autoupdates() {
	$title = __( 'Automatic security updates', 'speedwright-security-scanner' );
	if ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) {
		return dpshs_result( 'autoupd', 'fail', $title, __( 'All automatic updates are switched off (AUTOMATIC_UPDATER_DISABLED).', 'speedwright-security-scanner' ), __( 'Remove that line from <code>wp-config.php</code> unless you update every day by hand.', 'speedwright-security-scanner' ), 2 );
	}
	if ( defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE ) {
		return dpshs_result( 'autoupd', 'warn', $title, __( 'Core auto-updates are disabled (WP_AUTO_UPDATE_CORE is false).', 'speedwright-security-scanner' ), __( 'Set it to <code>minor</code> so security releases install automatically.', 'speedwright-security-scanner' ), 2 );
	}
	return dpshs_result( 'autoupd', 'pass', $title, __( 'WordPress can install security releases automatically.', 'speedwright-security-scanner' ), '', 2 );
}

/**
 * Unused plugins and themes.
 */
function dpshs_check_unused() {
	$title = __( 'Unused plugins and themes', 'speedwright-security-scanner' );
	if ( ! function_exists( 'get_plugins' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	$all      = get_plugins();
	$inactive = 0;
	foreach ( array_keys( $all ) as $file ) {
		if ( ! is_plugin_active( $file ) && ! ( is_multisite() && is_plugin_active_for_network( $file ) ) ) {
			++$inactive;
		}
	}
	$themes = wp_get_themes();
	$active = wp_get_theme();
	$parent = $active->parent();
	$keep   = array( $active->get_stylesheet() );
	if ( $parent ) {
		$keep[] = $parent->get_stylesheet();
	}
	$unused_t = max( 0, count( $themes ) - count( array_unique( $keep ) ) );
	if ( 0 === $inactive && $unused_t <= 1 ) {
		return dpshs_result( 'unused', 'pass', $title, __( 'No unused plugins and at most one spare theme.', 'speedwright-security-scanner' ), '', 1 );
	}
	return dpshs_result(
		'unused',
		'warn',
		$title,
		/* translators: 1: inactive plugins, 2: unused themes */
		sprintf( __( '%1$d inactive plugin(s) and %2$d unused theme(s) are installed.', 'speedwright-security-scanner' ), $inactive, $unused_t ),
		__( 'Inactive code can still be attacked. Delete what you do not use (keep one default theme as a fallback).', 'speedwright-security-scanner' ),
		1
	);
}

/**
 * HTTPS.
 */
function dpshs_check_https() {
	$title = __( 'HTTPS', 'speedwright-security-scanner' );
	$home  = home_url();
	$site  = site_url();
	if ( 0 !== strpos( $home, 'https://' ) || 0 !== strpos( $site, 'https://' ) ) {
		return dpshs_result( 'https', 'fail', $title, __( 'The site address is not set to https://.', 'speedwright-security-scanner' ), __( 'Install an SSL certificate (free from most hosts) and set both addresses to https in <strong>Settings &rarr; General</strong>.', 'speedwright-security-scanner' ), 3 );
	}
	if ( function_exists( 'force_ssl_admin' ) && ! force_ssl_admin() && ! is_ssl() ) {
		return dpshs_result( 'https', 'warn', $title, __( 'Addresses use https, but this request did not arrive over a secure connection.', 'speedwright-security-scanner' ), __( 'Redirect all http traffic to https at the server level.', 'speedwright-security-scanner' ), 2 );
	}
	return dpshs_result( 'https', 'pass', $title, __( 'The site uses https.', 'speedwright-security-scanner' ), '', 3 );
}

/**
 * Debug.
 */
function dpshs_check_debug() {
	$title = __( 'Debug mode', 'speedwright-security-scanner' );
	$debug = defined( 'WP_DEBUG' ) && WP_DEBUG;
	$show  = $debug && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY );
	if ( $show ) {
		return dpshs_result( 'debug', 'fail', $title, __( 'WP_DEBUG is on and errors are shown to visitors.', 'speedwright-security-scanner' ), __( 'On a live site set <code>WP_DEBUG</code> to <code>false</code> in <code>wp-config.php</code> (or at least <code>WP_DEBUG_DISPLAY</code> to false).', 'speedwright-security-scanner' ), 3 );
	}
	if ( $debug ) {
		return dpshs_result( 'debug', 'warn', $title, __( 'WP_DEBUG is on (errors are hidden). Logs can grow and may expose paths.', 'speedwright-security-scanner' ), __( 'Turn it off when you are done debugging.', 'speedwright-security-scanner' ), 2 );
	}
	return dpshs_result( 'debug', 'pass', $title, __( 'Debug mode is off.', 'speedwright-security-scanner' ), '', 3 );
}

/**
 * File editor.
 */
function dpshs_check_file_editor() {
	$title = __( 'Dashboard file editor', 'speedwright-security-scanner' );
	if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) {
		return dpshs_result( 'fileedit', 'pass', $title, __( 'The theme and plugin editor is disabled.', 'speedwright-security-scanner' ), '', 2 );
	}
	return dpshs_result( 'fileedit', 'warn', $title, __( 'Admins can edit PHP files from the dashboard. If an admin account is stolen, attackers can run code.', 'speedwright-security-scanner' ), __( 'Add <code>define( \'DISALLOW_FILE_EDIT\', true );</code> to <code>wp-config.php</code>.', 'speedwright-security-scanner' ), 2 );
}

/**
 * Salts.
 */
function dpshs_check_salts() {
	$title = __( 'Security keys and salts', 'speedwright-security-scanner' );
	$keys  = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
	$bad   = 0;
	foreach ( $keys as $k ) {
		if ( ! defined( $k ) ) {
			++$bad;
			continue;
		}
		$v = constant( $k );
		if ( ! is_string( $v ) || strlen( $v ) < 32 || false !== stripos( $v, 'put your unique phrase here' ) ) {
			++$bad;
		}
	}
	if ( $bad > 0 ) {
		return dpshs_result( 'salts', 'fail', $title, __( 'One or more keys are missing, short or still the default text.', 'speedwright-security-scanner' ), __( 'Generate new keys at the official WordPress salt generator (api.wordpress.org/secret-key/1.1/salt/) and paste them into <code>wp-config.php</code>. This logs everyone out once.', 'speedwright-security-scanner' ), 3 );
	}
	return dpshs_result( 'salts', 'pass', $title, __( 'All eight keys and salts are set.', 'speedwright-security-scanner' ), '', 3 );
}

/**
 * Table prefix.
 */
function dpshs_check_prefix() {
	global $wpdb;
	$title = __( 'Database table prefix', 'speedwright-security-scanner' );
	if ( 'wp_' === $wpdb->prefix ) {
		return dpshs_result( 'prefix', 'info', $title, __( 'The default prefix wp_ is used. Changing it on a running site is risky and gives only a small benefit, so it is not scored.', 'speedwright-security-scanner' ) );
	}
	return dpshs_result( 'prefix', 'pass', $title, __( 'A custom table prefix is used.', 'speedwright-security-scanner' ), '', 1 );
}

/**
 * Registration.
 */
function dpshs_check_registration() {
	$title = __( 'User registration', 'speedwright-security-scanner' );
	if ( ! get_option( 'users_can_register' ) ) {
		return dpshs_result( 'register', 'pass', $title, __( 'Public registration is closed.', 'speedwright-security-scanner' ), '', 2 );
	}
	$role = get_option( 'default_role' );
	if ( in_array( $role, array( 'administrator', 'editor', 'shop_manager' ), true ) ) {
		return dpshs_result(
			'register',
			'fail',
			$title,
			/* translators: %s: role name */
			sprintf( __( 'Anyone can register and the default role is "%s".', 'speedwright-security-scanner' ), esc_html( $role ) ),
			__( 'Set <strong>New User Default Role</strong> to Subscriber in <strong>Settings &rarr; General</strong>, or close registration.', 'speedwright-security-scanner' ),
			3
		);
	}
	return dpshs_result( 'register', 'info', $title, __( 'Public registration is open with a low-privilege default role. Fine if you need it; consider a spam protection method.', 'speedwright-security-scanner' ) );
}

/**
 * XML-RPC.
 */
function dpshs_check_xmlrpc() {
	$title = __( 'XML-RPC', 'speedwright-security-scanner' );
	// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter.
	if ( apply_filters( 'xmlrpc_enabled', true ) ) {
		return dpshs_result( 'xmlrpc', 'warn', $title, __( 'XML-RPC is enabled. Attackers use it for brute-force attempts.', 'speedwright-security-scanner' ), __( 'If you do not use the mobile app, Jetpack or remote publishing, block <code>xmlrpc.php</code> at the server or add <code>add_filter( \'xmlrpc_enabled\', \'__return_false\' );</code> in a small plugin.', 'speedwright-security-scanner' ), 1 );
	}
	return dpshs_result( 'xmlrpc', 'pass', $title, __( 'XML-RPC is disabled.', 'speedwright-security-scanner' ), '', 1 );
}

/**
 * Admin user.
 */
function dpshs_check_admin_user() {
	$title = __( 'Username "admin"', 'speedwright-security-scanner' );
	if ( get_user_by( 'login', 'admin' ) ) {
		return dpshs_result( 'adminuser', 'warn', $title, __( 'A user named "admin" exists. It is the first name bots try.', 'speedwright-security-scanner' ), __( 'Create a new administrator with a different name, move the content to it, then delete the old account.', 'speedwright-security-scanner' ), 2 );
	}
	return dpshs_result( 'adminuser', 'pass', $title, __( 'No user is called "admin".', 'speedwright-security-scanner' ), '', 2 );
}

/**
 * Admin count.
 */
function dpshs_check_admin_count() {
	$title = __( 'Number of administrators', 'speedwright-security-scanner' );
	$users = get_users(
		array(
			'role'   => 'administrator',
			'fields' => 'ID',
			'number' => 50,
		)
	);
	$n     = count( $users );
	if ( $n > 3 ) {
		return dpshs_result(
			'admins',
			'warn',
			$title,
			/* translators: %d: number of administrators */
			sprintf( __( 'There are %d administrator accounts.', 'speedwright-security-scanner' ), $n ),
			__( 'Give people only the role they need (Editor, Author, Shop manager). Fewer admins means fewer accounts to protect.', 'speedwright-security-scanner' ),
			2
		);
	}
	/* translators: %d: number of administrators */
	return dpshs_result( 'admins', 'pass', $title, sprintf( __( '%d administrator account(s).', 'speedwright-security-scanner' ), $n ), '', 2 );
}

/**
 * Locate wp-config.php.
 *
 * @return string
 */
function dpshs_wpconfig_path() {
	if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
		return ABSPATH . 'wp-config.php';
	}
	if ( file_exists( dirname( ABSPATH ) . '/wp-config.php' ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
		return dirname( ABSPATH ) . '/wp-config.php';
	}
	return '';
}

/**
 * wp-config permissions.
 */
function dpshs_check_wpconfig_perms() {
	$title = __( 'wp-config.php permissions', 'speedwright-security-scanner' );
	$path  = dpshs_wpconfig_path();
	if ( '' === $path ) {
		return dpshs_result( 'wpconfig', 'info', $title, __( 'wp-config.php could not be located.', 'speedwright-security-scanner' ) );
	}
	$perms = @fileperms( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	if ( false === $perms ) {
		return dpshs_result( 'wpconfig', 'info', $title, __( 'Permissions could not be read.', 'speedwright-security-scanner' ) );
	}
	$mode = substr( sprintf( '%o', $perms ), -3 );
	if ( $perms & 0x0002 ) {
		return dpshs_result(
			'wpconfig',
			'fail',
			$title,
			/* translators: %s: octal permission */
			sprintf( __( 'wp-config.php is writable by every user on the server (%s).', 'speedwright-security-scanner' ), esc_html( $mode ) ),
			__( 'Set permissions to 640 or 600 in your file manager or over SFTP.', 'speedwright-security-scanner' ),
			3
		);
	}
	if ( $perms & 0x0004 ) {
		return dpshs_result(
			'wpconfig',
			'info',
			$title,
			/* translators: %s: octal permission */
			sprintf( __( 'wp-config.php is readable by other server users (%s). On shared hosting 640 is stricter, but many hosts require 644.', 'speedwright-security-scanner' ), esc_html( $mode ) )
		);
	}
	/* translators: %s: octal permission */
	return dpshs_result( 'wpconfig', 'pass', $title, sprintf( __( 'Permissions are %s.', 'speedwright-security-scanner' ), esc_html( $mode ) ), '', 3 );
}

/**
 * readme.html and similar.
 */
function dpshs_check_readme() {
	$title = __( 'Version-revealing files', 'speedwright-security-scanner' );
	$found = array();
	foreach ( array( 'readme.html', 'license.txt' ) as $f ) {
		if ( file_exists( ABSPATH . $f ) ) {
			$found[] = $f;
		}
	}
	if ( in_array( 'readme.html', $found, true ) ) {
		return dpshs_result(
			'readme',
			'warn',
			$title,
			__( 'readme.html is public and shows your WordPress version.', 'speedwright-security-scanner' ),
			__( 'Delete <code>readme.html</code> from the site root (WordPress puts it back on core updates, so repeat after updating, or block it at the server).', 'speedwright-security-scanner' ),
			1
		);
	}
	return dpshs_result( 'readme', 'pass', $title, __( 'readme.html is not present.', 'speedwright-security-scanner' ), '', 1 );
}

/**
 * PHP files in uploads.
 */
function dpshs_check_uploads_php() {
	$title = __( 'PHP files inside uploads', 'speedwright-security-scanner' );
	$up    = wp_get_upload_dir();
	$base  = isset( $up['basedir'] ) ? $up['basedir'] : '';
	if ( '' === $base || ! is_dir( $base ) ) {
		return dpshs_result( 'uploads_php', 'info', $title, __( 'The uploads folder could not be read.', 'speedwright-security-scanner' ) );
	}
	$found   = array();
	$checked = 0;
	$limit   = 20000;
	$start   = microtime( true );
	try {
		$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
		foreach ( $it as $file ) {
			++$checked;
			if ( $checked > $limit || ( microtime( true ) - $start ) > 20 ) {
				break;
			}
			$name = $file->getFilename();
			if ( preg_match( '/\.(php[0-9]?|phtml|phar)$/i', $name ) && 'index.php' !== $name ) {
				$found[] = str_replace( $base, '', $file->getPathname() );
				if ( count( $found ) >= 10 ) {
					break;
				}
			}
		}
	} catch ( \Throwable $e ) {
		return dpshs_result( 'uploads_php', 'info', $title, __( 'The uploads folder could not be fully scanned.', 'speedwright-security-scanner' ) );
	}
	if ( ! empty( $found ) ) {
		return dpshs_result(
			'uploads_php',
			'fail',
			$title,
			/* translators: %s: list of files */
			sprintf( __( 'Executable files were found where only media should be: %s', 'speedwright-security-scanner' ), '<code>' . esc_html( implode( '</code>, <code>', $found ) ) . '</code>' ),
			__( 'This is a common sign of a hacked site. Inspect these files, delete anything you did not upload, change all passwords and restore from a clean backup if needed.', 'speedwright-security-scanner' ),
			3
		);
	}
	return dpshs_result(
		'uploads_php',
		'pass',
		$title,
		/* translators: %d: number of files */
		sprintf( __( 'No PHP files found (%d files checked).', 'speedwright-security-scanner' ), min( $checked, $limit ) ),
		'',
		3
	);
}

/**
 * Core checksums against api.wordpress.org.
 */
function dpshs_check_checksums() {
	global $wp_version, $wp_local_package;
	$title  = __( 'WordPress core file integrity', 'speedwright-security-scanner' );
	$locale = function_exists( 'get_locale' ) ? get_locale() : 'en_US';
	$url    = add_query_arg(
		array(
			'version' => $wp_version,
			'locale'  => $locale,
		),
		'https://api.wordpress.org/core/checksums/1.0/'
	);
	$res    = wp_remote_get( $url, array( 'timeout' => 15 ) );
	if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) ) {
		return dpshs_result( 'checksums', 'info', $title, __( 'The official checksum list could not be downloaded, so core files were not compared.', 'speedwright-security-scanner' ) );
	}
	$data = json_decode( wp_remote_retrieve_body( $res ), true );
	if ( ! is_array( $data ) || empty( $data['checksums'] ) || ! is_array( $data['checksums'] ) ) {
		return dpshs_result( 'checksums', 'info', $title, __( 'No checksum list exists for this exact WordPress version or language (for example a beta build).', 'speedwright-security-scanner' ) );
	}
	$ignore   = array( 'wp-config-sample.php', 'readme.html', 'license.txt', 'wp-content/plugins/hello.php', 'wp-content/plugins/akismet/', 'wp-content/themes/', 'wp-content/languages/', 'wp-content/index.php', 'wp-content/plugins/index.php' );
	$modified = array();
	$missing  = array();
	$checked  = 0;
	$start    = microtime( true );
	foreach ( $data['checksums'] as $file => $sum ) {
		$skip = false;
		foreach ( $ignore as $i ) {
			if ( 0 === strpos( $file, $i ) ) {
				$skip = true;
				break;
			}
		}
		if ( $skip ) {
			continue;
		}
		if ( ( microtime( true ) - $start ) > 40 ) {
			break;
		}
		$path = ABSPATH . $file;
		++$checked;
		if ( ! file_exists( $path ) ) {
			$missing[] = $file;
		} elseif ( md5_file( $path ) !== $sum ) {
			$modified[] = $file;
		}
	}
	if ( ! empty( $modified ) ) {
		return dpshs_result(
			'checksums',
			'fail',
			$title,
			/* translators: 1: count, 2: file list */
			sprintf( __( '%1$d core file(s) differ from the official copy: %2$s', 'speedwright-security-scanner' ), count( $modified ), '<code>' . esc_html( implode( '</code>, <code>', array_slice( $modified, 0, 8 ) ) ) . '</code>' ),
			__( 'Core files should never be edited. Re-install WordPress from <strong>Dashboard &rarr; Updates &rarr; Re-install now</strong>. If you did not change them, treat this as a possible hack.', 'speedwright-security-scanner' ),
			3
		);
	}
	if ( count( $missing ) > 5 ) {
		return dpshs_result(
			'checksums',
			'warn',
			$title,
			/* translators: %d: count */
			sprintf( __( '%d core files are missing.', 'speedwright-security-scanner' ), count( $missing ) ),
			__( 'Re-install WordPress from <strong>Dashboard &rarr; Updates &rarr; Re-install now</strong>.', 'speedwright-security-scanner' ),
			2
		);
	}
	/* translators: %d: number of files */
	return dpshs_result( 'checksums', 'pass', $title, sprintf( __( 'All %d core files match the official release.', 'speedwright-security-scanner' ), $checked ), '', 3 );
}

/**
 * Security headers.
 */
function dpshs_check_headers() {
	$title = __( 'Security headers', 'speedwright-security-scanner' );
	$res   = dpshs_http( home_url( '/' ) );
	if ( is_wp_error( $res ) ) {
		return dpshs_result( 'headers', 'info', $title, __( 'The home page could not be requested from the server, so headers were not checked.', 'speedwright-security-scanner' ) );
	}
	$h       = wp_remote_retrieve_headers( $res );
	$missing = array();
	if ( empty( $h['x-content-type-options'] ) ) {
		$missing[] = 'X-Content-Type-Options';
	}
	$csp = isset( $h['content-security-policy'] ) ? (string) ( is_array( $h['content-security-policy'] ) ? implode( ' ', $h['content-security-policy'] ) : $h['content-security-policy'] ) : '';
	if ( empty( $h['x-frame-options'] ) && false === stripos( $csp, 'frame-ancestors' ) ) {
		$missing[] = 'X-Frame-Options';
	}
	if ( empty( $h['referrer-policy'] ) ) {
		$missing[] = 'Referrer-Policy';
	}
	if ( 0 === strpos( home_url(), 'https://' ) && empty( $h['strict-transport-security'] ) ) {
		$missing[] = 'Strict-Transport-Security';
	}
	if ( empty( $missing ) ) {
		return dpshs_result( 'headers', 'pass', $title, __( 'The main security headers are set.', 'speedwright-security-scanner' ), '', 2 );
	}
	return dpshs_result(
		'headers',
		count( $missing ) >= 3 ? 'warn' : 'info',
		$title,
		/* translators: %s: list of header names */
		sprintf( __( 'Missing: %s', 'speedwright-security-scanner' ), '<code>' . esc_html( implode( '</code>, <code>', $missing ) ) . '</code>' ),
		__( 'Add these headers in your server config or CDN. Example (Apache): <code>Header always set X-Content-Type-Options "nosniff"</code>. Test carefully, especially HSTS and framing.', 'speedwright-security-scanner' ),
		2
	);
}

/**
 * REST users.
 */
function dpshs_check_rest_users() {
	$title = __( 'Public user list (REST API)', 'speedwright-security-scanner' );
	$res   = dpshs_http( rest_url( 'wp/v2/users' ), array( 'redirection' => 0 ) );
	if ( is_wp_error( $res ) ) {
		return dpshs_result( 'restusers', 'info', $title, __( 'The REST API could not be requested from the server.', 'speedwright-security-scanner' ) );
	}
	$code = (int) wp_remote_retrieve_response_code( $res );
	$body = json_decode( wp_remote_retrieve_body( $res ), true );
	if ( 200 === $code && is_array( $body ) && ! empty( $body ) && isset( $body[0]['slug'] ) ) {
		return dpshs_result( 'restusers', 'warn', $title, __( 'Visitors can list usernames through /wp-json/wp/v2/users.', 'speedwright-security-scanner' ), __( 'Restrict the users endpoint for logged-out visitors, or use a hardening setting in your security plugin or server rules. Strong passwords and login limits matter more.', 'speedwright-security-scanner' ), 1 );
	}
	return dpshs_result( 'restusers', 'pass', $title, __( 'Usernames are not exposed to visitors through the REST API.', 'speedwright-security-scanner' ), '', 1 );
}

/**
 * Author enumeration.
 */
function dpshs_check_author_enum() {
	$title = __( 'Username discovery via ?author=1', 'speedwright-security-scanner' );
	$res   = dpshs_http( home_url( '/?author=1' ), array( 'redirection' => 0 ) );
	if ( is_wp_error( $res ) ) {
		return dpshs_result( 'authorenum', 'info', $title, __( 'The request could not be made from the server.', 'speedwright-security-scanner' ) );
	}
	$code = (int) wp_remote_retrieve_response_code( $res );
	$loc  = (string) wp_remote_retrieve_header( $res, 'location' );
	if ( $code >= 300 && $code < 400 && false !== strpos( $loc, '/author/' ) ) {
		return dpshs_result( 'authorenum', 'warn', $title, __( 'Opening ?author=1 redirects to /author/username/, which reveals a login name.', 'speedwright-security-scanner' ), __( 'Block author query strings at the server, or redirect them to the home page.', 'speedwright-security-scanner' ), 1 );
	}
	return dpshs_result( 'authorenum', 'pass', $title, __( 'Author numbers do not reveal usernames.', 'speedwright-security-scanner' ), '', 1 );
}

/**
 * Public debug log.
 */
function dpshs_check_debug_log() {
	$title = __( 'Public debug.log', 'speedwright-security-scanner' );
	$res   = dpshs_http( content_url( '/debug.log' ), array( 'redirection' => 0 ) );
	if ( is_wp_error( $res ) ) {
		return dpshs_result( 'debuglog', 'info', $title, __( 'The request could not be made from the server.', 'speedwright-security-scanner' ) );
	}
	$code = (int) wp_remote_retrieve_response_code( $res );
	$body = (string) wp_remote_retrieve_body( $res );
	if ( 200 === $code && '' !== trim( $body ) && false === stripos( $body, '<html' ) ) {
		return dpshs_result( 'debuglog', 'fail', $title, __( 'wp-content/debug.log can be downloaded by anyone. It can contain paths and sensitive data.', 'speedwright-security-scanner' ), __( 'Delete the file, turn off <code>WP_DEBUG_LOG</code>, or point it to a folder outside the web root. Block <code>.log</code> files at the server.', 'speedwright-security-scanner' ), 3 );
	}
	return dpshs_result( 'debuglog', 'pass', $title, __( 'debug.log is not publicly reachable.', 'speedwright-security-scanner' ), '', 3 );
}

/**
 * Directory listing.
 */
function dpshs_check_dir_listing() {
	$title = __( 'Directory listing in uploads', 'speedwright-security-scanner' );
	$up    = wp_get_upload_dir();
	if ( empty( $up['baseurl'] ) ) {
		return dpshs_result( 'dirlist', 'info', $title, __( 'The uploads address could not be determined.', 'speedwright-security-scanner' ) );
	}
	$res = dpshs_http( trailingslashit( $up['baseurl'] ), array( 'redirection' => 0 ) );
	if ( is_wp_error( $res ) ) {
		return dpshs_result( 'dirlist', 'info', $title, __( 'The request could not be made from the server.', 'speedwright-security-scanner' ) );
	}
	$code = (int) wp_remote_retrieve_response_code( $res );
	$body = (string) wp_remote_retrieve_body( $res );
	if ( 200 === $code && ( false !== stripos( $body, 'Index of /' ) || false !== stripos( $body, '<title>Index of' ) ) ) {
		return dpshs_result( 'dirlist', 'fail', $title, __( 'Anyone can browse the uploads folder like a file manager.', 'speedwright-security-scanner' ), __( 'Disable directory listing: add <code>Options -Indexes</code> to <code>.htaccess</code> (Apache) or remove <code>autoindex on</code> (Nginx).', 'speedwright-security-scanner' ), 2 );
	}
	return dpshs_result( 'dirlist', 'pass', $title, __( 'Directory listing is off.', 'speedwright-security-scanner' ), '', 2 );
}
