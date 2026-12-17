<?php

/**
 * Print uid 1 and the installer state. Lab oracle only.
 */

declare(strict_types=1);

const LAB_ROOT = '/opt/drupal/web';

$_SERVER['SCRIPT_FILENAME'] = LAB_ROOT . '/index.php';
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['HTTP_HOST'] = '127.0.0.1';
$_SERVER['SERVER_NAME'] = '127.0.0.1';
$_SERVER['SERVER_PORT'] = '80';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/';
chdir(LAB_ROOT);

$autoloader = require LAB_ROOT . '/autoload.php';
$request = Symfony\Component\HttpFoundation\Request::createFromGlobals();
$kernel = Drupal\Core\DrupalKernel::createFromRequest($request, $autoloader, 'prod', FALSE);
$kernel->boot();
$kernel->preHandle($request);

$account = Drupal\user\Entity\User::load(1);
$name = $account === NULL ? '' : $account->getAccountName();
$mail = $account === NULL ? '' : (string) $account->getEmail();
$task = (string) Drupal::state()->get('install_task');
$installed_at = (string) Drupal::state()->get('install_time');
echo $name . "\t" . $mail . "\t" . $task . "\t" . $installed_at . PHP_EOL;
