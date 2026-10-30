FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server sudo python3 ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash investigator \
    && echo 'investigator:integration-fixture-only' | chpasswd \
    && mkdir -p /run/sshd /home/investigator/.ssh \
    && chmod 0700 /home/investigator/.ssh \
    && chown investigator:investigator /home/investigator/.ssh \
    && printf 'investigator ALL=(root) ALL\nDefaults:investigator timestamp_timeout=0\n' > /etc/sudoers.d/investigator \
    && chmod 0440 /etc/sudoers.d/investigator
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
