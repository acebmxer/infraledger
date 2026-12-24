# A small Active Directory domain for the tests: Samba as its domain controller, filled by
# start.sh. Nothing in it is real. For tests only: its passwords are in start.sh.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules winbind \
        python3-samba smbclient ldb-tools \
    && rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf

COPY start.sh /start.sh
EXPOSE 389 636 445
CMD ["sh", "/start.sh"]
