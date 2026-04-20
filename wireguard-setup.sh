# Install tools if missing
sudo apt install -y wireguard-tools

# Generate server keys
sudo mkdir -p /etc/wireguard
wg_priv=$(wg genkey)
echo $wg_priv | sudo tee /etc/wireguard/privatekey > /dev/null
echo $wg_priv | wg pubkey | sudo tee /etc/wireguard/publickey > /dev/null

# Write the config
sudo tee /etc/wireguard/wg0.conf << EOF
[Interface]
PrivateKey = $wg_priv
Address = 10.10.0.1/24
ListenPort = 51820
SaveConfig = false
EOF

# Lock it down — private key must not be world-readable
sudo chmod 600 /etc/wireguard/wg0.conf
sudo chmod 600 /etc/wireguard/privatekey
