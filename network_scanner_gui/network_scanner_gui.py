import tkinter as tk
from tkinter import ttk, messagebox
import scapy.all as scapy
import socket
import csv
import json
import threading
import ipaddress

# ---------------------------
# Network Scanner Functions
# ---------------------------

def scan(ip_range, progress_callback=None):
    # Expand IP range into individual hosts
    network = ipaddress.ip_network(ip_range, strict=False)
    clients_list = []
    total = network.num_addresses
    count = 0

    for ip in network.hosts():
        arp_request = scapy.ARP(pdst=str(ip))
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered = scapy.srp(arp_request_broadcast, timeout=0.5, verbose=False)[0]

        for element in answered:
            clients_list.append({"ip": element[1].psrc, "mac": element[1].hwsrc})

        count += 1
        if progress_callback:
            progress_callback(count, total)

    return clients_list

def port_scan(ip, ports=[22, 80, 443]):
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.3)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass
    return open_ports

# ---------------------------
# GUI Functions
# ---------------------------

def start_scan():
    target = entry_ip.get()
    if not target:
        messagebox.showerror("Error", "Please enter a target IP range")
        return

    # Disable button while scanning
    btn_scan.config(state="disabled")
    progress_var.set(0)
    progress_bar.update()

    def thread_task():
        results = scan(target, update_progress)

        # Clear old results
        for row in tree.get_children():
            tree.delete(row)

        for device in results:
            open_ports = port_scan(device["ip"])
            ports_str = ", ".join(map(str, open_ports)) if open_ports else "None"
            tree.insert("", "end", values=(device["ip"], device["mac"], ports_str))

        btn_scan.config(state="normal")
        messagebox.showinfo("Scan Complete", f"Found {len(results)} devices.")

    threading.Thread(target=thread_task).start()

def update_progress(done, total):
    percent = int((done / total) * 100)
    progress_var.set(percent)
    progress_bar.update()

def save_csv():
    results = []
    for row in tree.get_children():
        results.append(tree.item(row)["values"])

    with open("scan_results_gui.csv", "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["IP Address", "MAC Address", "Open Ports"])
        writer.writerows(results)

    messagebox.showinfo("Saved", "Results saved to scan_results_gui.csv")

def save_json():
    results = []
    for row in tree.get_children():
        values = tree.item(row)["values"]
        results.append({"ip": values[0], "mac": values[1], "open_ports": values[2]})

    with open("scan_results_gui.json", "w") as jsonfile:
        json.dump(results, jsonfile, indent=4)

    messagebox.showinfo("Saved", "Results saved to scan_results_gui.json")

# ---------------------------
# Tkinter GUI Setup
# ---------------------------

root = tk.Tk()
root.title("FortiScanner - Network Scanner")
root.geometry("700x450")

frame = ttk.Frame(root, padding=10)
frame.pack(fill="x")

label = ttk.Label(frame, text="Enter Target IP Range (e.g., 192.168.1.0/24):")
label.pack(side="left", padx=5)

entry_ip = ttk.Entry(frame, width=30)
entry_ip.pack(side="left", padx=5)

btn_scan = ttk.Button(frame, text="Scan", command=start_scan)
btn_scan.pack(side="left", padx=5)

# Progress Bar
progress_var = tk.IntVar()
progress_bar = ttk.Progressbar(root, orient="horizontal", length=600, mode="determinate", variable=progress_var)
progress_bar.pack(pady=10)

# Results table
tree = ttk.Treeview(root, columns=("IP", "MAC", "Ports"), show="headings")
tree.heading("IP", text="IP Address")
tree.heading("MAC", text="MAC Address")
tree.heading("Ports", text="Open Ports")
tree.pack(fill="both", expand=True, pady=10)

# Save buttons
btn_frame = ttk.Frame(root, padding=10)
btn_frame.pack(fill="x")

btn_csv = ttk.Button(btn_frame, text="Save as CSV", command=save_csv)
btn_csv.pack(side="left", padx=5)

btn_json = ttk.Button(btn_frame, text="Save as JSON", command=save_json)
btn_json.pack(side="left", padx=5)

root.mainloop()
