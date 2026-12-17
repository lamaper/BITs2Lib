ARG DRUPAL_IMAGE=drupal:11.4.12-apache
FROM ${DRUPAL_IMAGE}

COPY install-site.php /usr/local/bin/install-site.php
COPY uid1.php /usr/local/bin/uid1.php
COPY lab-entry.sh /usr/local/bin/lab-entry.sh
RUN chmod 0755 /usr/local/bin/lab-entry.sh \
    && chmod 0644 /usr/local/bin/install-site.php /usr/local/bin/uid1.php

ENTRYPOINT ["/usr/local/bin/lab-entry.sh"]
