#!/usr/bin/env python3
"""
Advanced Packet Visualization Tool for Ubuntu 22.04
Dynamic filtering by application, protocol, and packet type

Dependencies:
    sudo apt-get install python3-pyqt5 python3-scapy python3-psutil
    pip3 install pyqtgraph

Usage:
    sudo python3 packet_visualizer.py
"""

import sys
import os
import json
import csv
from datetime import datetime
from collections import deque, defaultdict
from threading import Thread, Lock
import time

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    print("Warning: psutil not installed. App detection limited.")

from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QLabel, QPushButton, QComboBox, 
                             QListWidget, QGroupBox, QFileDialog, QSpinBox,
                             QMessageBox, QCheckBox, QGridLayout, QSplitter,
                             QListWidgetItem)
from PyQt5.QtCore import QTimer, Qt, pyqtSignal, QObject
from PyQt5.QtGui import QFont, QPalette, QColor

import pyqtgraph as pg

try:
    from scapy.all import sniff, rdpcap, TCP, UDP, ICMP, ARP, IP, get_if_list
    from scapy.layers.dns import DNS
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("ERROR: Scapy not installed!")

# Constants
MAX_BUFFER_SIZE = 1000
UPDATE_INTERVAL = 1000
CHUNK_SIZE = 500


class NetworkMonitor:
    """Monitor network connections and map to applications"""
    
    def __init__(self):
        self.connections = {}
        self.port_to_app = {}
        self.last_update = 0
        self.update_connections()
    
    def update_connections(self):
        """Update current network connections"""
        if not PSUTIL_AVAILABLE:
            return
        
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.laddr and conn.pid:
                    try:
                        proc = psutil.Process(conn.pid)
                        app_name = proc.name()
                        self.port_to_app[conn.laddr.port] = app_name
                        self.connections[conn.laddr.port] = {
                            'app': app_name,
                            'pid': conn.pid,
                            'status': conn.status
                        }
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
        except Exception as e:
            pass
    
    def get_app_for_port(self, port, protocol='Unknown'):
        """Get application name for a port"""
        # Update every 5 seconds
        if time.time() - self.last_update > 5:
            self.update_connections()
            self.last_update = time.time()
        
        if port in self.port_to_app:
            return self.port_to_app[port]
        
        # Well-known ports
        well_known = {
            80: 'HTTP Server', 443: 'HTTPS Server', 22: 'SSH',
            53: 'DNS', 21: 'FTP', 25: 'SMTP', 110: 'POP3',
            143: 'IMAP', 3306: 'MySQL', 5432: 'PostgreSQL',
            6379: 'Redis', 8080: 'HTTP-Alt', 3389: 'RDP'
        }
        
        if port in well_known:
            return well_known[port]
        elif port < 1024:
            return 'System Service'
        elif 49152 <= port <= 65535:
            proto_map = {
                'HTTP': 'Web Browser', 'HTTPS': 'Web Browser',
                'DNS': 'DNS Client', 'SSH': 'SSH Client'
            }
            return proto_map.get(protocol, 'Application')
        else:
            return 'Application'


class PacketProcessor(QObject):
    """Process packets efficiently with detailed time series per type/app/protocol"""
    
    update_signal = pyqtSignal(dict)
    
    def __init__(self):
        super().__init__()
        self.lock = Lock()
        self.running = False
        self.paused = False
        self.monitor = NetworkMonitor()
        
        # Statistics
        self.stats = self._init_stats()
        self.app_stats = defaultdict(lambda: self._init_app_stats())
        self.protocol_stats = defaultdict(int)
        
        # Time series data - store per category
        self.time_series = {
            'general': deque(maxlen=200),
            'tcp': deque(maxlen=200),
            'udp': deque(maxlen=200),
            'icmp': deque(maxlen=200),
            'arp': deque(maxlen=200),
            'other': deque(maxlen=200)
        }
        
        # Per-app time series
        self.app_time_series = defaultdict(lambda: deque(maxlen=200))
        
        # Per-protocol time series
        self.protocol_time_series = defaultdict(lambda: deque(maxlen=200))
        
        # Time tracking
        self.start_time = None
        self.last_second = None
        self.current_counts = {
            'general': 0, 'tcp': 0, 'udp': 0, 
            'icmp': 0, 'arp': 0, 'other': 0
        }
        self.current_app_counts = defaultdict(int)
        self.current_protocol_counts = defaultdict(int)
    
    def _init_stats(self):
        return {
            'total': 0, 'lost': 0, 'tcp': 0, 'udp': 0,
            'icmp': 0, 'arp': 0, 'other': 0,
            'delays': [], 'start_time': None, 'bytes': 0
        }
    
    def _init_app_stats(self):
        return {
            'total': 0, 'tcp': 0, 'udp': 0, 'icmp': 0,
            'other': 0, 'lost': 0, 'bytes': 0, 'ports': set()
        }
    
    def reset_stats(self):
        with self.lock:
            self.stats = self._init_stats()
            self.app_stats.clear()
            self.protocol_stats.clear()
            
            # Clear all time series
            for key in self.time_series:
                self.time_series[key].clear()
            self.app_time_series.clear()
            self.protocol_time_series.clear()
            
            self.start_time = time.time()
            self.stats['start_time'] = self.start_time
            self.last_second = int(self.start_time)
            self.current_counts = {
                'general': 0, 'tcp': 0, 'udp': 0, 
                'icmp': 0, 'arp': 0, 'other': 0
            }
            self.current_app_counts.clear()
            self.current_protocol_counts.clear()
    
    def process_packet(self, packet):
        if self.paused or not SCAPY_AVAILABLE:
            return
        
        with self.lock:
            try:
                self.stats['total'] += 1
                current_time = time.time()
                
                if self.start_time is None:
                    self.start_time = current_time
                    self.stats['start_time'] = current_time
                    self.last_second = int(current_time)
                
                # Check if we moved to a new second
                current_second = int(current_time)
                if current_second != self.last_second:
                    relative_time = self.last_second - int(self.start_time)
                    
                    # Store time series for all categories
                    self.time_series['general'].append({
                        'time': relative_time,
                        'count': self.current_counts['general']
                    })
                    self.time_series['tcp'].append({
                        'time': relative_time,
                        'count': self.current_counts['tcp']
                    })
                    self.time_series['udp'].append({
                        'time': relative_time,
                        'count': self.current_counts['udp']
                    })
                    self.time_series['icmp'].append({
                        'time': relative_time,
                        'count': self.current_counts['icmp']
                    })
                    self.time_series['arp'].append({
                        'time': relative_time,
                        'count': self.current_counts['arp']
                    })
                    self.time_series['other'].append({
                        'time': relative_time,
                        'count': self.current_counts['other']
                    })
                    
                    # Store per-app time series
                    for app, count in self.current_app_counts.items():
                        self.app_time_series[app].append({
                            'time': relative_time,
                            'count': count
                        })
                    
                    # Store per-protocol time series
                    for proto, count in self.current_protocol_counts.items():
                        self.protocol_time_series[proto].append({
                            'time': relative_time,
                            'count': count
                        })
                    
                    # Reset counts
                    self.current_counts = {
                        'general': 0, 'tcp': 0, 'udp': 0,
                        'icmp': 0, 'arp': 0, 'other': 0
                    }
                    self.current_app_counts.clear()
                    self.current_protocol_counts.clear()
                    self.last_second = current_second
                
                # Extract packet info
                pkt_size = len(packet)
                self.stats['bytes'] += pkt_size
                
                pkt_type = 'other'
                protocol = 'Unknown'
                src_port = 0
                dst_port = 0
                app_name = 'Unknown'
                
                # Identify packet type and protocol
                if packet.haslayer(TCP):
                    pkt_type = 'tcp'
                    self.stats['tcp'] += 1
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                    protocol = self._identify_protocol(packet, dst_port, src_port)
                    
                elif packet.haslayer(UDP):
                    pkt_type = 'udp'
                    self.stats['udp'] += 1
                    src_port = packet[UDP].sport
                    dst_port = packet[UDP].dport
                    protocol = self._identify_protocol(packet, dst_port, src_port)
                    
                elif packet.haslayer(ICMP):
                    pkt_type = 'icmp'
                    self.stats['icmp'] += 1
                    protocol = 'ICMP'
                    
                elif packet.haslayer(ARP):
                    pkt_type = 'arp'
                    self.stats['arp'] += 1
                    protocol = 'ARP'
                else:
                    self.stats['other'] += 1
                
                # Map to application
                app_name = self.monitor.get_app_for_port(src_port, protocol)
                if app_name == 'Application' and dst_port:
                    alt_app = self.monitor.get_app_for_port(dst_port, protocol)
                    if alt_app != 'Application':
                        app_name = alt_app
                
                # Update current second counts
                self.current_counts['general'] += 1
                self.current_counts[pkt_type] += 1
                self.current_app_counts[app_name] += 1
                self.current_protocol_counts[protocol] += 1
                
                # Update app statistics
                self.app_stats[app_name]['total'] += 1
                self.app_stats[app_name][pkt_type] += 1
                self.app_stats[app_name]['bytes'] += pkt_size
                if src_port:
                    self.app_stats[app_name]['ports'].add(src_port)
                if dst_port:
                    self.app_stats[app_name]['ports'].add(dst_port)
                
                # Update protocol statistics
                self.protocol_stats[protocol] += 1
                
                # Calculate delay
                if len(self.stats['delays']) < 1000:
                    if len(self.stats['delays']) > 0:
                        delay = (current_time - self.last_packet_time) * 1000
                        self.stats['delays'].append(delay)
                self.last_packet_time = current_time
                
            except Exception as e:
                print(f"Packet processing error: {e}")
    
    def _identify_protocol(self, packet, dst_port, src_port):
        """Identify application protocol"""
        if packet.haslayer(DNS):
            return 'DNS'
        
        if packet.haslayer(TCP):
            try:
                payload = bytes(packet[TCP].payload)
                if payload.startswith(b'HTTP'):
                    return 'HTTP'
                if payload.startswith(b'GET') or payload.startswith(b'POST'):
                    return 'HTTP'
            except:
                pass
        
        port_map = {
            80: 'HTTP', 443: 'HTTPS', 21: 'FTP', 22: 'SSH',
            53: 'DNS', 25: 'SMTP', 110: 'POP3', 143: 'IMAP',
            3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
            8080: 'HTTP-Alt', 3389: 'RDP', 5353: 'mDNS',
            123: 'NTP', 67: 'DHCP', 68: 'DHCP'
        }
        
        if dst_port in port_map:
            return port_map[dst_port]
        if src_port in port_map:
            return port_map[src_port]
        
        return f'Port-{dst_port if dst_port else src_port}'
    
    def get_stats(self):
        with self.lock:
            delays = self.stats['delays']
            avg_delay = sum(delays) / len(delays) if delays else 0
            max_delay = max(delays) if delays else 0
            min_delay = min(delays) if delays else 0
            
            duration = (time.time() - self.start_time) if self.start_time else 0
            
            # Convert app_stats ports to list
            apps = {}
            for app, data in self.app_stats.items():
                apps[app] = data.copy()
                apps[app]['ports'] = list(data['ports'])
            
            return {
                'total': self.stats['total'],
                'lost': self.stats['lost'],
                'tcp': self.stats['tcp'],
                'udp': self.stats['udp'],
                'icmp': self.stats['icmp'],
                'arp': self.stats['arp'],
                'other': self.stats['other'],
                'bytes': self.stats['bytes'],
                'avg_delay': avg_delay,
                'max_delay': max_delay,
                'min_delay': min_delay,
                'duration': duration,
                'apps': apps,
                'protocols': dict(self.protocol_stats),
                'time_series': dict(self.time_series),
                'app_time_series': dict(self.app_time_series),
                'protocol_time_series': dict(self.protocol_time_series)
            }


class PacketVisualizerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.processor = PacketProcessor()
        self.capture_thread = None
        self.selected_app = "General"
        self.selected_protocol = None
        
        self.init_ui()
        
        # Update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_display)
        self.update_timer.start(UPDATE_INTERVAL)
    
    def init_ui(self):
        self.setWindowTitle('Advanced Packet Visualizer - Dynamic Filtering')
        self.setGeometry(100, 100, 1600, 900)
        
        self.set_dark_theme()
        
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QVBoxLayout(main_widget)
        main_layout.setSpacing(5)
        main_layout.setContentsMargins(10, 10, 10, 10)
        
        # Header
        header = self.create_header()
        main_layout.addWidget(header, stretch=15)
        
        # Main content
        content_splitter = QSplitter(Qt.Horizontal)
        
        self.app_list_widget = self.create_app_list()
        graph_widget = self.create_graph_area()
        protocol_widget = self.create_protocol_area()
        
        content_splitter.addWidget(self.app_list_widget)
        content_splitter.addWidget(graph_widget)
        content_splitter.addWidget(protocol_widget)
        
        content_splitter.setStretchFactor(0, 20)
        content_splitter.setStretchFactor(1, 50)
        content_splitter.setStretchFactor(2, 30)
        
        main_layout.addWidget(content_splitter, stretch=70)
        
        # Footer
        footer = self.create_footer()
        main_layout.addWidget(footer, stretch=15)
    
    def set_dark_theme(self):
        app = QApplication.instance()
        palette = QPalette()
        palette.setColor(QPalette.Window, QColor(53, 53, 53))
        palette.setColor(QPalette.WindowText, Qt.white)
        palette.setColor(QPalette.Base, QColor(35, 35, 35))
        palette.setColor(QPalette.AlternateBase, QColor(53, 53, 53))
        palette.setColor(QPalette.Text, Qt.white)
        palette.setColor(QPalette.Button, QColor(53, 53, 53))
        palette.setColor(QPalette.ButtonText, Qt.white)
        palette.setColor(QPalette.Link, QColor(42, 130, 218))
        palette.setColor(QPalette.Highlight, QColor(42, 130, 218))
        palette.setColor(QPalette.HighlightedText, Qt.black)
        app.setPalette(palette)
        
        pg.setConfigOption('background', (35, 35, 35))
        pg.setConfigOption('foreground', 'w')
    
    def create_header(self):
        group = QGroupBox("Controls")
        layout = QHBoxLayout()
        
        self.import_btn = QPushButton("Import PCAP")
        self.import_btn.clicked.connect(self.import_pcap)
        
        layout.addWidget(QLabel("Interface:"))
        self.interface_combo = QComboBox()
        self.refresh_interfaces()
        
        self.refresh_iface_btn = QPushButton("↻")
        self.refresh_iface_btn.setMaximumWidth(30)
        self.refresh_iface_btn.clicked.connect(self.refresh_interfaces)
        
        self.start_btn = QPushButton("Start")
        self.start_btn.clicked.connect(self.start_capture)
        
        self.pause_btn = QPushButton("Pause")
        self.pause_btn.clicked.connect(self.pause_capture)
        self.pause_btn.setEnabled(False)
        
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop_capture)
        self.stop_btn.setEnabled(False)
        
        layout.addWidget(QLabel("Refresh (ms):"))
        self.refresh_spin = QSpinBox()
        self.refresh_spin.setRange(100, 5000)
        self.refresh_spin.setValue(1000)
        self.refresh_spin.setSingleStep(100)
        self.refresh_spin.valueChanged.connect(lambda v: self.update_timer.setInterval(v))
        
        layout.addWidget(self.import_btn)
        layout.addWidget(QLabel("|"))
        layout.addWidget(QLabel("Live:"))
        layout.addWidget(self.interface_combo)
        layout.addWidget(self.refresh_iface_btn)
        layout.addWidget(self.start_btn)
        layout.addWidget(self.pause_btn)
        layout.addWidget(self.stop_btn)
        layout.addWidget(QLabel("|"))
        layout.addWidget(QLabel("Refresh:"))
        layout.addWidget(self.refresh_spin)
        layout.addStretch()
        
        group.setLayout(layout)
        return group
    
    def refresh_interfaces(self):
        self.interface_combo.clear()
        if SCAPY_AVAILABLE:
            try:
                interfaces = get_if_list()
                self.interface_combo.addItems(interfaces)
                for iface in ['eth0', 'wlan0', 'enp0s3', 'wlp2s0', 'ens33']:
                    idx = self.interface_combo.findText(iface)
                    if idx >= 0:
                        self.interface_combo.setCurrentIndex(idx)
                        break
            except:
                self.interface_combo.addItems(['lo', 'any'])
        else:
            self.interface_combo.addItems(['any'])
    
    def create_app_list(self):
        group = QGroupBox("Applications (Click to Filter)")
        layout = QVBoxLayout()
        
        self.app_listwidget = QListWidget()
        
        item = QListWidgetItem("General")
        item.setForeground(QColor(76, 175, 80))
        self.app_listwidget.addItem(item)
        self.app_listwidget.setCurrentRow(0)
        
        self.app_listwidget.currentItemChanged.connect(self.on_app_selected)
        
        layout.addWidget(self.app_listwidget)
        group.setLayout(layout)
        return group
    
    def create_graph_area(self):
        group = QGroupBox("Network Traffic Graph (Dynamic Filtering)")
        layout = QVBoxLayout()
        
        # Graph info label
        self.graph_info_label = QLabel("<b>Showing:</b> General Traffic")
        self.graph_info_label.setStyleSheet("color: #4CAF50; font-size: 12px; padding: 5px;")
        layout.addWidget(self.graph_info_label)
        
        # Time series graph
        self.time_plot = pg.PlotWidget(title="Packets Per Second")
        self.time_plot.setLabel('left', 'Packets/sec')
        self.time_plot.setLabel('bottom', 'Time (seconds)')
        self.time_plot.showGrid(x=True, y=True, alpha=0.3)
        self.time_plot.setBackground((35, 35, 35))
        self.time_curve = self.time_plot.plot(pen=pg.mkPen(color=(76, 175, 80), width=2))
        
        layout.addWidget(self.time_plot, stretch=60)
        
        # Metrics
        metrics_group = QGroupBox("Current Filter Metrics")
        metrics_layout = QGridLayout()
        
        self.metric_labels = {}
        metrics = [
            ('Total', 'total'), ('TCP', 'tcp'), ('UDP', 'udp'),
            ('ICMP', 'icmp'), ('Lost', 'lost'), ('Bytes', 'bytes'),
            ('Avg Delay', 'avg'), ('Max Delay', 'max'), ('Min Delay', 'min')
        ]
        
        for i, (label, key) in enumerate(metrics):
            lbl = QLabel(f"<b>{label}:</b>")
            val = QLabel("0")
            val.setStyleSheet("color: #4CAF50; font-size: 13px;")
            self.metric_labels[key] = val
            metrics_layout.addWidget(lbl, i // 3, (i % 3) * 2)
            metrics_layout.addWidget(val, i // 3, (i % 3) * 2 + 1)
        
        metrics_group.setLayout(metrics_layout)
        layout.addWidget(metrics_group, stretch=20)
        
        self.download_btn = QPushButton("Download Data")
        self.download_btn.clicked.connect(self.download_data)
        layout.addWidget(self.download_btn, stretch=5)
        
        group.setLayout(layout)
        return group
    
    def create_protocol_area(self):
        group = QGroupBox("Filters (Click to Apply)")
        layout = QVBoxLayout()
        
        # Packet type filters
        type_group = QGroupBox("Packet Type Filter")
        type_layout = QVBoxLayout()
        self.type_checks = {}
        for ptype in ['TCP', 'UDP', 'ICMP', 'ARP', 'Other']:
            check = QCheckBox(ptype)
            check.setChecked(False)
            check.stateChanged.connect(self.on_filter_changed)
            self.type_checks[ptype] = check
            type_layout.addWidget(check)
        
        type_group.setLayout(type_layout)
        
        # Protocol filter
        proto_group = QGroupBox("Protocol Filter (Click Item)")
        proto_layout = QVBoxLayout()
        
        self.clear_proto_btn = QPushButton("Clear Protocol Filter")
        self.clear_proto_btn.clicked.connect(self.clear_protocol_filter)
        proto_layout.addWidget(self.clear_proto_btn)
        
        self.proto_list = QListWidget()
        self.proto_list.setMaximumHeight(200)
        self.proto_list.itemClicked.connect(self.on_protocol_selected)
        proto_layout.addWidget(self.proto_list)
        
        proto_group.setLayout(proto_layout)
        
        self.download_filtered_btn = QPushButton("Download Filtered")
        self.download_filtered_btn.clicked.connect(self.download_filtered)
        
        layout.addWidget(type_group)
        layout.addWidget(proto_group)
        layout.addWidget(self.download_filtered_btn)
        layout.addStretch()
        
        group.setLayout(layout)
        return group
    
    def create_footer(self):
        group = QGroupBox("Global Statistics (All Packets)")
        layout = QHBoxLayout()
        
        self.footer_labels = {}
        metrics = [
            ('Total', 'total'), ('Lost', 'lost'), ('TCP', 'tcp'),
            ('UDP', 'udp'), ('Duration', 'duration')
        ]
        
        for label, key in metrics:
            lbl = QLabel(f"<b>{label}:</b>")
            val = QLabel("0")
            val.setStyleSheet("color: #2196F3; font-size: 14px; font-weight: bold;")
            self.footer_labels[key] = val
            layout.addWidget(lbl)
            layout.addWidget(val)
            layout.addWidget(QLabel("|"))
        
        self.status_label = QLabel("Status: <span style='color: #FFC107;'>Idle</span>")
        layout.addWidget(self.status_label)
        layout.addStretch()
        
        self.download_summary_btn = QPushButton("Download Summary")
        self.download_summary_btn.clicked.connect(self.download_summary)
        layout.addWidget(self.download_summary_btn)
        
        group.setLayout(layout)
        return group
    
    def import_pcap(self):
        if not SCAPY_AVAILABLE:
            QMessageBox.warning(self, "Error", "Scapy not installed!")
            return
        
        filename, _ = QFileDialog.getOpenFileName(
            self, "Import PCAP", "", "PCAP Files (*.pcap *.pcapng);;All Files (*)"
        )
        
        if filename:
            self.status_label.setText("Status: <span style='color: #FF9800;'>Loading...</span>")
            QApplication.processEvents()
            Thread(target=self._load_pcap, args=(filename,), daemon=True).start()
    
    def _load_pcap(self, filename):
        try:
            self.processor.reset_stats()
            packets = rdpcap(filename)
            
            for i, packet in enumerate(packets):
                self.processor.process_packet(packet)
                if i % 100 == 0:
                    time.sleep(0.001)
            
            self.status_label.setText(f"Status: <span style='color: #4CAF50;'>Loaded {len(packets)} packets</span>")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to load: {e}")
    
    def start_capture(self):
        if not SCAPY_AVAILABLE:
            QMessageBox.warning(self, "Error", "Scapy not installed!")
            return
        
        if os.geteuid() != 0:
            QMessageBox.warning(self, "Root Required", 
                              "Live capture needs root.\nRun: sudo python3 packet_visualizer.py")
            return
        
        self.processor.reset_stats()
        self.processor.running = True
        self.processor.paused = False
        
        interface = self.interface_combo.currentText()
        self.capture_thread = Thread(target=self._capture, args=(interface,), daemon=True)
        self.capture_thread.start()
        
        self.start_btn.setEnabled(False)
        self.pause_btn.setEnabled(True)
        self.stop_btn.setEnabled(True)
        self.status_label.setText(f"Status: <span style='color: #4CAF50;'>Capturing on {interface}</span>")
    
    def _capture(self, interface):
        try:
            sniff(iface=interface, prn=self.processor.process_packet,
                  store=False, stop_filter=lambda x: not self.processor.running)
        except Exception as e:
            print(f"Capture error: {e}")
    
    def pause_capture(self):
        self.processor.paused = not self.processor.paused
        if self.processor.paused:
            self.pause_btn.setText("Resume")
            self.status_label.setText("Status: <span style='color: #FF9800;'>Paused</span>")
        else:
            self.pause_btn.setText("Pause")
            self.status_label.setText("Status: <span style='color: #4CAF50;'>Capturing</span>")
    
    def stop_capture(self):
        self.processor.running = False
        self.processor.paused = False
        
        self.start_btn.setEnabled(True)
        self.pause_btn.setEnabled(False)
        self.stop_btn.setEnabled(False)
        self.pause_btn.setText("Pause")
        self.status_label.setText("Status: <span style='color: #FFC107;'>Stopped</span>")
    
    def on_app_selected(self, current, previous):
        if current:
            self.selected_app = current.text()
            self.update_graph_display()
    
    def on_filter_changed(self):
        self.update_graph_display()
    
    def on_protocol_selected(self, item):
        self.selected_protocol = item.text().split(':')[0]
        self.update_graph_display()
    
    def clear_protocol_filter(self):
        self.selected_protocol = None
        self.proto_list.clearSelection()
        self.update_graph_display()
    
    def update_graph_display(self):
        """Update graph based on current filters"""
        stats = self.processor.get_stats()
        
        # Determine what to show based on filters
        active_filters = []
        
        # Check packet type filters
        checked_types = [k.lower() for k, v in self.type_checks.items() if v.isChecked()]
        
        # Build filter description
        filter_desc = []
        
        if self.selected_app != "General":
            filter_desc.append(f"App: {self.selected_app}")
        
        if checked_types:
            filter_desc.append(f"Type: {', '.join(checked_types).upper()}")
        
        if self.selected_protocol:
            filter_desc.append(f"Protocol: {self.selected_protocol}")
        
        # Determine which time series to display
        x_data = []
        y_data = []
        graph_color = (76, 175, 80)  # Green
        
        if self.selected_protocol:
            # Show protocol-specific graph
            if self.selected_protocol in stats['protocol_time_series']:
                series = list(stats['protocol_time_series'][self.selected_protocol])
                if series:
                    x_data = [p['time'] for p in series]
                    y_data = [p['count'] for p in series]
                    graph_color = (255, 152, 0)  # Orange
        
        elif checked_types:
            # Show filtered packet type graph
            if len(checked_types) == 1:
                # Single type selected
                type_key = checked_types[0]
                if type_key in stats['time_series']:
                    series = list(stats['time_series'][type_key])
                    if series:
                        x_data = [p['time'] for p in series]
                        y_data = [p['count'] for p in series]
                        
                        # Color by type
                        colors = {
                            'tcp': (33, 150, 243),   # Blue
                            'udp': (156, 39, 176),   # Purple
                            'icmp': (255, 235, 59),  # Yellow
                            'arp': (255, 87, 34),    # Deep Orange
                            'other': (158, 158, 158) # Gray
                        }
                        graph_color = colors.get(type_key, (76, 175, 80))
            else:
                # Multiple types - combine them
                combined = {}
                for type_key in checked_types:
                    if type_key in stats['time_series']:
                        for point in stats['time_series'][type_key]:
                            t = point['time']
                            combined[t] = combined.get(t, 0) + point['count']
                
                if combined:
                    x_data = sorted(combined.keys())
                    y_data = [combined[t] for t in x_data]
                    graph_color = (103, 58, 183)  # Deep Purple
        
        elif self.selected_app != "General":
            # Show app-specific graph
            if self.selected_app in stats['app_time_series']:
                series = list(stats['app_time_series'][self.selected_app])
                if series:
                    x_data = [p['time'] for p in series]
                    y_data = [p['count'] for p in series]
                    graph_color = (0, 188, 212)  # Cyan
        
        else:
            # Show general graph
            series = list(stats['time_series']['general'])
            if series:
                x_data = [p['time'] for p in series]
                y_data = [p['count'] for p in series]
                graph_color = (76, 175, 80)  # Green
        
        # Update graph
        self.time_curve.setData(x_data, y_data)
        self.time_curve.setPen(pg.mkPen(color=graph_color, width=2))
        
        # Update info label
        if filter_desc:
            self.graph_info_label.setText(f"<b>Showing:</b> {' | '.join(filter_desc)}")
            self.graph_info_label.setStyleSheet("color: #FF9800; font-size: 12px; padding: 5px;")
        else:
            self.graph_info_label.setText("<b>Showing:</b> General Traffic (All Packets)")
            self.graph_info_label.setStyleSheet("color: #4CAF50; font-size: 12px; padding: 5px;")
        
        # Update metrics based on filters
        self.update_metrics_display(stats)
    
    def update_metrics_display(self, stats):
        """Update metrics based on current filters"""
        
        # Determine metrics to display
        if self.selected_app != "General":
            # Show app-specific metrics
            app_data = stats['apps'].get(self.selected_app, {})
            
            # If packet type filter is active, filter the app data
            checked_types = [k.lower() for k, v in self.type_checks.items() if v.isChecked()]
            
            if checked_types:
                # Sum only selected types
                total = sum(app_data.get(t, 0) for t in checked_types if t != 'other')
                if 'other' in checked_types:
                    total += app_data.get('other', 0)
                
                tcp = app_data.get('tcp', 0) if 'tcp' in checked_types else 0
                udp = app_data.get('udp', 0) if 'udp' in checked_types else 0
                icmp = app_data.get('icmp', 0) if 'icmp' in checked_types else 0
            else:
                total = app_data.get('total', 0)
                tcp = app_data.get('tcp', 0)
                udp = app_data.get('udp', 0)
                icmp = app_data.get('icmp', 0)
            
            self.metric_labels['total'].setText(str(total))
            self.metric_labels['tcp'].setText(str(tcp))
            self.metric_labels['udp'].setText(str(udp))
            self.metric_labels['icmp'].setText(str(icmp))
            self.metric_labels['lost'].setText(str(app_data.get('lost', 0)))
            
            bytes_val = app_data.get('bytes', 0)
            if bytes_val > 1024*1024:
                self.metric_labels['bytes'].setText(f"{bytes_val/(1024*1024):.2f} MB")
            elif bytes_val > 1024:
                self.metric_labels['bytes'].setText(f"{bytes_val/1024:.2f} KB")
            else:
                self.metric_labels['bytes'].setText(f"{bytes_val} B")
            
            # Delays are global
            self.metric_labels['avg'].setText(f"{stats['avg_delay']:.2f} ms")
            self.metric_labels['max'].setText(f"{stats['max_delay']:.2f} ms")
            min_delay = stats['min_delay']
            self.metric_labels['min'].setText(f"{min_delay:.2f} ms" if min_delay > 0 else "N/A")
            
        else:
            # Show filtered or general metrics
            checked_types = [k.lower() for k, v in self.type_checks.items() if v.isChecked()]
            
            if checked_types:
                # Sum only selected types
                total = sum(stats.get(t, 0) for t in checked_types if t != 'other')
                if 'other' in checked_types:
                    total += stats.get('other', 0)
                
                tcp = stats.get('tcp', 0) if 'tcp' in checked_types else 0
                udp = stats.get('udp', 0) if 'udp' in checked_types else 0
                icmp = stats.get('icmp', 0) if 'icmp' in checked_types else 0
            elif self.selected_protocol:
                # Show protocol-specific count
                total = stats['protocols'].get(self.selected_protocol, 0)
                tcp = total if 'TCP' in self.selected_protocol else 0
                udp = total if 'UDP' in self.selected_protocol else 0
                icmp = total if 'ICMP' in self.selected_protocol else 0
            else:
                # Show all
                total = stats['total']
                tcp = stats['tcp']
                udp = stats['udp']
                icmp = stats['icmp']
            
            self.metric_labels['total'].setText(str(total))
            self.metric_labels['tcp'].setText(str(tcp))
            self.metric_labels['udp'].setText(str(udp))
            self.metric_labels['icmp'].setText(str(icmp))
            self.metric_labels['lost'].setText(str(stats['lost']))
            
            bytes_val = stats['bytes']
            if bytes_val > 1024*1024:
                self.metric_labels['bytes'].setText(f"{bytes_val/(1024*1024):.2f} MB")
            elif bytes_val > 1024:
                self.metric_labels['bytes'].setText(f"{bytes_val/1024:.2f} KB")
            else:
                self.metric_labels['bytes'].setText(f"{bytes_val} B")
            
            self.metric_labels['avg'].setText(f"{stats['avg_delay']:.2f} ms")
            self.metric_labels['max'].setText(f"{stats['max_delay']:.2f} ms")
            min_delay = stats['min_delay']
            self.metric_labels['min'].setText(f"{min_delay:.2f} ms" if min_delay > 0 else "N/A")
    
    def update_display(self):
        """Main update function called by timer"""
        stats = self.processor.get_stats()
        
        # Update app list
        current_apps = {self.app_listwidget.item(i).text() 
                       for i in range(self.app_listwidget.count())}
        
        for app_name in stats['apps'].keys():
            if app_name not in current_apps:
                item = QListWidgetItem(app_name)
                item.setForeground(QColor(255, 255, 255))
                self.app_listwidget.addItem(item)
        
        # Update protocol list
        self.proto_list.clear()
        for proto, count in sorted(stats['protocols'].items(), 
                                   key=lambda x: x[1], reverse=True)[:15]:
            pct = (count / stats['total'] * 100) if stats['total'] > 0 else 0
            self.proto_list.addItem(f"{proto}: {count} ({pct:.1f}%)")
        
        # Update graph and metrics
        self.update_graph_display()
        
        # Update footer (always shows global stats)
        self.footer_labels['total'].setText(str(stats['total']))
        self.footer_labels['lost'].setText(str(stats['lost']))
        self.footer_labels['tcp'].setText(str(stats['tcp']))
        self.footer_labels['udp'].setText(str(stats['udp']))
        self.footer_labels['duration'].setText(f"{stats['duration']:.1f}s")
    
    def download_data(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Data", "", "CSV Files (*.csv);;JSON Files (*.json)"
        )
        
        if filename:
            stats = self.processor.get_stats()
            
            try:
                if filename.endswith('.json'):
                    with open(filename, 'w') as f:
                        json.dump(stats, f, indent=2)
                else:
                    with open(filename, 'w', newline='') as f:
                        writer = csv.writer(f)
                        writer.writerow(['Metric', 'Value'])
                        writer.writerow(['Total Packets', stats['total']])
                        writer.writerow(['TCP Packets', stats['tcp']])
                        writer.writerow(['UDP Packets', stats['udp']])
                        writer.writerow(['ICMP Packets', stats['icmp']])
                        writer.writerow(['ARP Packets', stats['arp']])
                        writer.writerow(['Lost Packets', stats['lost']])
                        writer.writerow(['Total Bytes', stats['bytes']])
                        writer.writerow(['Avg Delay (ms)', f"{stats['avg_delay']:.2f}"])
                        writer.writerow(['Max Delay (ms)', f"{stats['max_delay']:.2f}"])
                        writer.writerow(['Min Delay (ms)', f"{stats['min_delay']:.2f}"])
                        writer.writerow(['Duration (s)', f"{stats['duration']:.1f}"])
                        writer.writerow([])
                        writer.writerow(['Application', 'Total', 'TCP', 'UDP', 'Other', 'Bytes'])
                        for app, data in sorted(stats['apps'].items(), 
                                               key=lambda x: x[1]['total'], reverse=True):
                            writer.writerow([app, data['total'], data['tcp'], 
                                           data['udp'], data['other'], data['bytes']])
                
                QMessageBox.information(self, "Success", f"Data saved to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save: {e}")
    
    def download_filtered(self):
        checked_types = [k.upper() for k, v in self.type_checks.items() if v.isChecked()]
        stats = self.processor.get_stats()
        
        filter_info = []
        if self.selected_app != "General":
            filter_info.append(f"Application: {self.selected_app}")
        if checked_types:
            filter_info.append(f"Types: {', '.join(checked_types)}")
        if self.selected_protocol:
            filter_info.append(f"Protocol: {self.selected_protocol}")
        
        if not filter_info:
            filter_info.append("No filters active")
        
        QMessageBox.information(self, "Filter Information", 
                              "Current Filters:\n" + "\n".join(filter_info) + 
                              "\n\nUse 'Download Data' to export statistics.")
    
    def download_summary(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Summary", "", "Text Files (*.txt)"
        )
        
        if filename:
            stats = self.processor.get_stats()
            
            try:
                with open(filename, 'w') as f:
                    f.write("=" * 70 + "\n")
                    f.write("PACKET VISUALIZATION TOOL - SUMMARY REPORT\n")
                    f.write("=" * 70 + "\n\n")
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Duration: {stats['duration']:.2f} seconds\n\n")
                    
                    f.write("GLOBAL STATISTICS\n")
                    f.write("-" * 70 + "\n")
                    f.write(f"Total Packets:        {stats['total']:>10}\n")
                    f.write(f"Lost Packets:         {stats['lost']:>10}\n")
                    f.write(f"TCP Packets:          {stats['tcp']:>10}\n")
                    f.write(f"UDP Packets:          {stats['udp']:>10}\n")
                    f.write(f"ICMP Packets:         {stats['icmp']:>10}\n")
                    f.write(f"ARP Packets:          {stats['arp']:>10}\n")
                    f.write(f"Other Packets:        {stats['other']:>10}\n")
                    f.write(f"Total Bytes:          {stats['bytes']:>10}\n\n")
                    
                    f.write("DELAY METRICS\n")
                    f.write("-" * 70 + "\n")
                    f.write(f"Average Delay:        {stats['avg_delay']:>10.2f} ms\n")
                    f.write(f"Maximum Delay:        {stats['max_delay']:>10.2f} ms\n")
                    f.write(f"Minimum Delay:        {stats['min_delay']:>10.2f} ms\n\n")
                    
                    f.write("APPLICATION BREAKDOWN\n")
                    f.write("-" * 70 + "\n")
                    for app, data in sorted(stats['apps'].items(), 
                                           key=lambda x: x[1]['total'], reverse=True):
                        f.write(f"\n{app}:\n")
                        f.write(f"  Total:    {data['total']:>8}  ")
                        f.write(f"TCP: {data['tcp']:>6}  ")
                        f.write(f"UDP: {data['udp']:>6}  ")
                        f.write(f"Other: {data['other']:>6}\n")
                        f.write(f"  Bytes:    {data['bytes']:>8}  ")
                        f.write(f"Ports: {len(data['ports']):>6}\n")
                    
                    f.write("\nPROTOCOL DISTRIBUTION\n")
                    f.write("-" * 70 + "\n")
                    for proto, count in sorted(stats['protocols'].items(), 
                                              key=lambda x: x[1], reverse=True):
                        pct = (count / stats['total'] * 100) if stats['total'] > 0 else 0
                        f.write(f"{proto:25s}: {count:>8} ({pct:>5.2f}%)\n")
                    
                    f.write("\n" + "=" * 70 + "\n")
                
                QMessageBox.information(self, "Success", f"Summary saved to {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save summary: {e}")
    
    def closeEvent(self, event):
        if self.processor.running:
            self.stop_capture()
        event.accept()


def main():
    if not SCAPY_AVAILABLE:
        print("\n" + "="*70)
        print("ERROR: Scapy is not installed!")
        print("="*70)
        print("\nInstall dependencies:")
        print("  sudo apt-get install python3-pyqt5 python3-scapy python3-psutil")
        print("  pip3 install pyqtgraph")
        print("\nFor live capture, run with sudo:")
        print("  sudo python3 packet_visualizer.py")
        print("="*70 + "\n")
        return 1
    
    app = QApplication(sys.argv)
    app.setApplicationName("Packet Visualizer")
    app.setFont(QFont("Ubuntu", 10))
    
    window = PacketVisualizerApp()
    window.show()
    
    return app.exec_()


if __name__ == '__main__':
    sys.exit(main())