from flask import render_template, request, redirect, url_for, flash
from app import app
from app.auth.views import login, logout, register
from app.web.views import dashboard, traffic_analysis, vulnerability_scan

app.add_url_rule('/login', 'login', login, methods=['GET', 'POST'])
app.add_url_rule('/logout', 'logout', logout)
app.add_url_rule('/register', 'register', register, methods=['GET', 'POST'])
app.add_url_rule('/', 'dashboard', dashboard)
app.add_url_rule('/traffic', 'traffic_analysis', traffic_analysis)
app.add_url_rule('/vulnerability', 'vulnerability_scan', vulnerability_scan)
