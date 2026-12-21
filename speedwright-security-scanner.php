<?php
/**
 * Plugin Name:       Speedwright Security Scanner
 * Plugin URI:        https://itsdarshanpatel.com/portfolio/
 * Description:       Free, read-only security hardening scanner for WordPress. Checks 24 common weak spots and gives a score with plain-language fixes. Scan results never leave your site.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Darshan Patel
 * Author URI:        https://itsdarshanpatel.com
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       speedwright-security-scanner
 *
 * @package Speedwright_Security_Scanner
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'DPSHS_VERSION', '1.0.0' );
define( 'DPSHS_FILE', __FILE__ );

require_once __DIR__ . '/includes/framework.php';
require_once __DIR__ . '/includes/checks.php';
