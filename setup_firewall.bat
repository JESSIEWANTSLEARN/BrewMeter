@echo off
echo Adding Windows Defender Firewall Inbound Rules for BrewMeter (TCP Port 3000 & Port 80)...
netsh advfirewall firewall add rule name="BrewMeter Web Server (TCP 3000)" dir=in action=allow protocol=TCP localport=3000
netsh advfirewall firewall add rule name="BrewMeter Captive Portal (TCP 80)" dir=in action=allow protocol=TCP localport=80
echo Done! Guests and Laptop 2 can now reach http://192.168.137.1:3000 over Windows Mobile Hotspot.
pause
