import glob
import subprocess
import os
import re
from typing import Dict, List, Optional, Tuple

# What a generated rule uses to recognise the device
MATCH_SERIAL = "serial"  # Follows the device to any USB port
MATCH_PORT = "port"      # Whatever device of this model is in this USB port
MATCH_MODEL = "model"    # Every device of this model (not unique)

class DeviceManager:
    """
    Manages USB device detection and udev rule generation.
    Replicates functionality of namer.sh using Python.
    """

    def __init__(self):
        pass

    def run_command(self, cmd: List[str]) -> str:
        """Runs a shell command and returns stdout."""
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout.strip()
        except subprocess.CalledProcessError as e:
            print(f"Error running command {' '.join(cmd)}: {e}")
            return ""

    def list_potential_devices(self) -> List[str]:
        """Lists potential USB/Serial/Video devices from /dev."""
        patterns = [
            "/dev/ttyUSB*",
            "/dev/ttyACM*",
            "/dev/video*",
            "/dev/sd*" # Block devices, though less common for this use case
        ]
        devices = []
        for pattern in patterns:
            devices.extend(glob.glob(pattern))
        return sorted(devices)

    def get_device_info(self, device_path: str) -> Dict[str, str]:
        """
        Gathers detailed information about a device using udevadm.
        Returns a dictionary with keys: device, subsystem, vendor_id, product_id, serial, match_type, etc.
        """
        info = {
            "device": device_path,
            "name": os.path.basename(device_path),
            "subsystem": "",
            "vendor_id": "",
            "product_id": "",
            "serial": "",
            "match_type": "NONE",
            "model": "",
            "current_symlinks": "",
            "id_path": "",     # udev ID_PATH, stable per physical USB port
            "usb_port": "",    # Short form for display, e.g. 1-4.3
            "video_index": ""  # video4linux only: 0 is normally the image stream
        }

        # Query Udev properties
        props_output = self.run_command(["udevadm", "info", "--name=" + device_path, "--query=property"])
        props = {}
        for line in props_output.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                props[key] = value

        # Query existing symlinks
        symlinks_output = self.run_command(["udevadm", "info", "--query=symlink", "--name=" + device_path])
        links = symlinks_output.split()
        # Filter out standard system paths (by-id, by-path, by-uuid, etc)
        custom_links = []
        for link in links:
            if not any(x in link for x in ["by-id/", "by-path/", "by-uuid/", "by-partuuid/", "by-diskseq/"]):
                custom_links.append(link)
        info["current_symlinks"] = ", ".join(custom_links)


        # 1. Subsystem
        info["subsystem"] = props.get("SUBSYSTEM", "")
        
        # 2. Vendor/Product IDs
        info["vendor_id"] = props.get("ID_VENDOR_ID", "")
        info["product_id"] = props.get("ID_PRODUCT_ID", "")
        info["model"] = props.get("ID_MODEL", "Unknown Device")
        
        # Fallback: Attribute walk if missing
        if not info["vendor_id"] or not info["product_id"]:
            start_walk = False
            # udevadm info --attribute-walk --name=/dev/xyz
            walk_output = self.run_command(["udevadm", "info", "--attribute-walk", "--name=" + device_path])
            
            # Simple parser: look for the first occurrence of idVendor/idProduct in the chain
            # This mimics namer.sh logic: grep -m1
            v_match = re.search(r'ATTRS{idVendor}=="(.*?)"', walk_output)
            p_match = re.search(r'ATTRS{idProduct}=="(.*?)"', walk_output)
            
            if not info["vendor_id"] and v_match:
                info["vendor_id"] = v_match.group(1)
            if not info["product_id"] and p_match:
                info["product_id"] = p_match.group(1)

        # Physical location
        info["id_path"] = props.get("ID_PATH", "")
        ports = re.findall(r'/(\d+-[\d.]+):\d+\.\d+(?=/)', props.get("DEVPATH", ""))
        if ports:
            info["usb_port"] = ports[-1]

        # One camera exposes several /dev/video* nodes; the index tells them apart
        if info["subsystem"] == "video4linux":
            try:
                with open(f"/sys/class/video4linux/{info['name']}/index") as f:
                    info["video_index"] = f.read().strip()
            except OSError:
                pass

        # 3. Serial Number Strategy (Replicating namer.sh)
        # Priority: ID_SERIAL_SHORT > ID_SERIAL > ATTRS{serial}
        
        serial_short = props.get("ID_SERIAL_SHORT", "")
        serial_full = props.get("ID_SERIAL", "")
        # Without a real serial, udev fills ID_SERIAL with just "vendor_model",
        # which is the same for every device of that model.
        no_real_serial = serial_full == f"{props.get('ID_VENDOR', '')}_{props.get('ID_MODEL', '')}"
        
        if serial_short:
            info["serial"] = serial_short
            info["match_type"] = "ENV_SHORT"
        elif no_real_serial:
            pass
        elif serial_full:
            info["serial"] = serial_full
            info["match_type"] = "ENV_FULL"
        else:
             # Try to get serial from attribute walk if not in ENV
             walk_output = self.run_command(["udevadm", "info", "--attribute-walk", "--name=" + device_path])
             # Find first ATTRS{serial} that is not a mac address or PCI ID (simple check)
             # namer.sh logic: /ATTRS{serial}==/{if(!found && device ~ /video|tty|usb/){print; found=1}}
             
             for line in walk_output.splitlines():
                 m = re.search(r'ATTRS{serial}=="(.*?)"', line)
                 if m:
                     candidate = m.group(1)
                     # Basic filter for obviously non-serial things (like PCI addresses 0000:00:1d.0)
                     if ":" in candidate and "." in candidate: 
                         continue
                     if candidate.count(":") > 3: # MAC address like
                         continue
                         
                     info["serial"] = candidate
                     info["match_type"] = "ATTRS"
                     break

        return info

    def find_conflicts(self, device_info: Dict[str, str], devices: List[Dict[str, str]], match_by: str) -> List[Dict[str, str]]:
        """Connected devices in other USB ports that the same rule would also match."""
        if match_by == MATCH_PORT:
            return []
        keys = ["subsystem", "vendor_id", "product_id", "video_index"]
        if match_by == MATCH_SERIAL:
            keys.append("serial")
        return [d for d in devices
                if d["id_path"] != device_info["id_path"]
                and all(d[k] == device_info[k] for k in keys)]

    def recommend_match(self, device_info: Dict[str, str], devices: List[Dict[str, str]]) -> str:
        """Serial if it really identifies the device, otherwise the USB port."""
        if device_info["serial"] and not self.find_conflicts(device_info, devices, MATCH_SERIAL):
            return MATCH_SERIAL
        if device_info["id_path"]:
            return MATCH_PORT
        return MATCH_MODEL

    def generate_rule_content(self, device_info: Dict[str, str], symlink_name: str, match_by: str) -> str:
        """Generates the content of the udev rule file. match_by is one of the MATCH_* constants."""
        
        subsystem = device_info.get("subsystem", "usb")
        vendor = device_info.get("vendor_id")
        product = device_info.get("product_id")
        serial = device_info.get("serial")
        match_type = device_info.get("match_type")
        device_path = device_info.get("device")
        
        # Group determination
        group = "plugdev"
        if subsystem == "tty":
            group = "dialout"
        elif subsystem == "video4linux" or subsystem == "video": # video4linux for exact match subsystem
             group = "video"
        
        # Clean symlink name
        symlink_name = re.sub(r'[^a-zA-Z0-9_-]', '', symlink_name)

        header = f"""# USB Device: {symlink_name}
# Created by: Python USB Namer
# Device: {device_path}
# Type: {subsystem}
"""

        rule_part = ""
        
        # Pin the video node, otherwise all nodes of one camera compete for the name
        video_index = device_info.get("video_index")
        index_match = f'ATTR{{index}}=="{video_index}", ' if video_index else ""
        
        if match_by == MATCH_PORT:
            id_path = device_info.get("id_path")
            if not id_path:
                raise ValueError("Device has no USB port path")
            header += f"# Match: USB port {device_info.get('usb_port')} - the name stays with the port, not the device\n\n"
            rule_part = f'SUBSYSTEM=="{subsystem}", ATTRS{{idVendor}}=="{vendor}", ATTRS{{idProduct}}=="{product}", ENV{{ID_PATH}}=="{id_path}", {index_match}MODE="0666", GROUP="{group}", SYMLINK+="{symlink_name}"'
            
        elif match_by == MATCH_SERIAL:
            if not serial:
                raise ValueError("Device has no serial number")
            header += f"# Match: {match_type}\n# Serial: {serial}\n\n"
            
            if match_type == "ENV_SHORT":
                match_key = 'ENV{ID_SERIAL_SHORT}'
            elif match_type == "ENV_FULL":
                match_key = 'ENV{ID_SERIAL}'
            else:
                match_key = 'ATTRS{serial}' # Fallback representation
            
            rule_part = f'SUBSYSTEM=="{subsystem}", ATTRS{{idVendor}}=="{vendor}", ATTRS{{idProduct}}=="{product}", {match_key}=="{serial}", {index_match}MODE="0666", GROUP="{group}", SYMLINK+="{symlink_name}"'
            
        else:
            header += "# WARNING: No unique serial used - will match any device with same vendor/product ID\n\n"
            rule_part = f'SUBSYSTEM=="{subsystem}", ATTRS{{idVendor}}=="{vendor}", ATTRS{{idProduct}}=="{product}", {index_match}MODE="0666", GROUP="{group}", SYMLINK+="{symlink_name}"'

        return header + rule_part + "\n"

    def rule_path(self, symlink_name: str) -> str:
        """Rule file that belongs to a symlink name."""
        symlink_name = re.sub(r'[^a-zA-Z0-9_-]', '', symlink_name)
        return f"/etc/udev/rules.d/99-{symlink_name}.rules"

    def write_rule_file(self, symlink_name: str, content: str) -> Tuple[bool, str]:
        """Writes the rule file to /etc/udev/rules.d/"""
        filename = self.rule_path(symlink_name)
        
        try:
            if os.geteuid() != 0:
                return False, "Permission Denied: Must run as root to write rules."

            with open(filename, "w") as f:
                f.write(content)
            return True, f"Rule created at {filename}"
        except Exception as e:
            return False, str(e)

    def reload_udev(self) -> Tuple[bool, str]:
        """Reloads udev rules and triggers them."""
        if os.geteuid() != 0:
            return False, "Permission Denied: Must run as root to reload rules."
            
        try:
            self.run_command(["udevadm", "control", "--reload-rules"])
            self.run_command(["udevadm", "trigger"]) # Trigger all is safer to ensure it picks up
            return True, "Udev rules reloaded and triggered."
        except Exception as e:
            return False, f"Failed to reload rules: {e}"

    def delete_rule(self, symlink_name: str) -> Tuple[bool, str]:
        """Deletes the rule file associated with the symlink name."""
        symlink_name = re.sub(r'[^a-zA-Z0-9_-]', '', symlink_name) # Sanitize
        
        # Look for 99-{symlink_name}.rules or similar patterns
        # We enforce 99- prefix in creation, but lets be lenient in finding for deletion
        # actually, for safety, only delete what we created: 99-{name}.rules
        
        target = f"/etc/udev/rules.d/99-{symlink_name}.rules"
        
        if not os.path.exists(target):
             return False, f"Rule file not found: {target}"
             
        try:
            if os.geteuid() != 0:
                return False, "Permission Denied: Must run as root to delete rules."
                
            os.remove(target)
            return True, f"Deleted rule file: {target}"
        except Exception as e:
            return False, str(e)
