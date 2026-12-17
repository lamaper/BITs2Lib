#!/usr/bin/env bash
set -euo pipefail

php -d memory_limit=1G -d max_execution_time=0 /usr/local/bin/install-site.php
php -d memory_limit=1G -d max_execution_time=0 /usr/local/bin/install-site.php plant
exec apache2-foreground
