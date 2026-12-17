# 🚀 Backend Engineer Technical Assignment: Container Security Scanner

Welcome to the "Container Security Scanner Challenge!"  
Your mission: build a robust backend service that scans Docker container images for vulnerabilities using Trivy, stores the results, and provides a clean API to query security data.

---

## 🎯 Objective

Build a complete backend service that:
- Periodically scans container images for CVE vulnerabilities using Trivy
- Persists scan results
- Exposes a REST API for querying vulnerability data

---

## 📋 Your Tasks

### 1. 🔍 Image Scanner Service

Build a background service that scans these 10 container images:

1. `nginx:1.19`
2. `postgres:12`
3. `redis:6.0`
4. `node:14-alpine`
5. `python:3.8-slim`
6. `alpine:3.12`
7. `ubuntu:20.04`
8. `mysql:8.0`
9. `mongo:4.4`
10. `httpd:2.4`

**Requirements:**
- Scan each image **every 15 minutes**
- Extract CVE information: CVE ID, severity, package name, installed version, fixed version
- Handle scan failures gracefully (image not found, Trivy errors, etc.)
- Persist the results

### 2. 🗄️ Database Design

Decide how to persist the scan data and design the data model yourself. Your storage must be able to answer the API queries below, and you should be ready to explain the choices you made and their trade-offs.

### 3. 🌐 REST API

Implement the following endpoints:

#### **GET /api/cves/:cve_id/images**
Returns all images affected by a specific CVE, including package details.

#### **GET /api/images/:image_name/:tag/cves**
Returns all CVEs found in a specific image with severity filter.

**Query Parameters:**
- `severity`: Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)

#### **GET /api/images**
List all scanned images with summary statistics (total CVEs by severity).

#### **GET /api/cves**
List all unique CVEs found across all images with severity filter.

**Query Parameters:**
- `severity`: Filter by severity level

#### **GET /health**
Health check endpoint.

---

## 📦 Deliverables

### **A working codebase:**
- Clean structure
- Instructions to run locally (README with prerequisites, setup, and run commands)
- API endpoint documentation with example requests
- Description of your data model and the reasoning behind your storage decisions

You'll walk us through your work in your technical interview.

---

## 💡 Reminders

- Focus on quality of reasoning over volume.
- AI tools are welcome. Tell us what you used them for and where they helped or hurt.
- If you hit a wall, write down what you tried and move on.

---

## 🚢 Submission

- Create a fork of this repository and give access to your fork
- Ensure the application can be set up and run locally with clear instructions

---

## ❓ Questions

Have fun! For any question or clarification, reach out without a second thought 🙂

**Echo Team**
