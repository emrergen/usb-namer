from device_mgr import DeviceManager
import sys

def test_backend():
    print("Initializing DeviceManager...")
    mgr = DeviceManager()
    
    print("Listing potential devices...")
    devices = mgr.list_potential_devices()
    print(f"Found {len(devices)} potential devices: {devices}")
    
    infos = [mgr.get_device_info(dev) for dev in devices]
    for info in infos:
        print(f"--- Info for {info['device']} ---")
        print(info)
        
        print("Generating rule preview...")
        rule = mgr.generate_rule_content(info, "test_symlink_name", mgr.recommend_match(info, infos))
        print(rule)
        print("----------------------")
        
    print("Backend verification complete.")

if __name__ == "__main__":
    test_backend()
