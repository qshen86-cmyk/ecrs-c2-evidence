FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 tcpdump nmap curl netcat-openbsd strace hydra openssh-server sshpass openssl \
    iproute2 iputils-ping ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN echo 'root:labpass' | chpasswd \
    && sed -i 's/^#*PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

WORKDIR /lab
