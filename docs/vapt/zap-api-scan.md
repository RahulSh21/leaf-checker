# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 1 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Low | Warning |  | ZAP errors logged - see the zap.log file for details | 16    |
| Low | Warning |  | ZAP warnings logged - see the zap.log file for details | 1    |
| Info | Informational |  | Percentage of network failures | 1 % |
| Info | Informational | http://lint:8443 | Percentage of responses with status code 2xx | 2 % |
| Info | Informational | http://lint:8443 | Percentage of responses with status code 4xx | 97 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with content type application/json | 7 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with content type application/problem+json | 82 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with content type application/vnd.spring-boot.actuator.v3+json | 5 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with content type application/yaml | 2 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with method GET | 72 % |
| Info | Informational | http://lint:8443 | Percentage of endpoints with method POST | 27 % |
| Info | Informational | http://lint:8443 | Count of total endpoints | 40    |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| A Client Error response code was returned by the server | Informational | 44 |




## Alert Detail



### [ A Client Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Informational (High)

### Description

A response code of 400 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: http://lint:8443
  * Node Name: `http://lint:8443`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443
  * Node Name: `http://lint:8443`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/
  * Node Name: `http://lint:8443/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/4435043318265469167
  * Node Name: `http://lint:8443/4435043318265469167`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/actuator
  * Node Name: `http://lint:8443/actuator`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/actuator
  * Node Name: `http://lint:8443/actuator`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/actuator/
  * Node Name: `http://lint:8443/actuator/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/actuator/5531451124008565998
  * Node Name: `http://lint:8443/actuator/5531451124008565998`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/actuator/health/117363044212029007
  * Node Name: `http://lint:8443/actuator/health/117363044212029007`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1
  * Node Name: `http://lint:8443/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1
  * Node Name: `http://lint:8443/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/
  * Node Name: `http://lint:8443/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/6067761871720305413
  * Node Name: `http://lint:8443/v1/6067761871720305413`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1/admin
  * Node Name: `http://lint:8443/v1/admin`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin
  * Node Name: `http://lint:8443/v1/admin`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/
  * Node Name: `http://lint:8443/v1/admin/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/4813828695201154427
  * Node Name: `http://lint:8443/v1/admin/4813828695201154427`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy
  * Node Name: `http://lint:8443/v1/admin/policy`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy
  * Node Name: `http://lint:8443/v1/admin/policy`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/
  * Node Name: `http://lint:8443/v1/admin/policy/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/9040614073530806401
  * Node Name: `http://lint:8443/v1/admin/policy/9040614073530806401`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/actuator/health
  * Node Name: `http://lint:8443/v1/admin/policy/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/actuator/health
  * Node Name: `http://lint:8443/v1/admin/policy/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/approval-keys/
  * Node Name: `http://lint:8443/v1/approval-keys/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/openapi.yaml/
  * Node Name: `http://lint:8443/v1/openapi.yaml/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/profiles/
  * Node Name: `http://lint:8443/v1/profiles/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/profiles/2073522552514443318
  * Node Name: `http://lint:8443/v1/profiles/2073522552514443318`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1/profiles/id
  * Node Name: `http://lint:8443/v1/profiles/id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1/profiles/id/
  * Node Name: `http://lint:8443/v1/profiles/id/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1/rules/
  * Node Name: `http://lint:8443/v1/rules/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/computeMetadata/v1/
  * Node Name: `http://lint:8443/computeMetadata/v1/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/computeMetadata/v1/
  * Node Name: `http://lint:8443/computeMetadata/v1/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/latest/meta-data/
  * Node Name: `http://lint:8443/latest/meta-data/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/metadata/instance
  * Node Name: `http://lint:8443/metadata/instance`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/metadata/v1
  * Node Name: `http://lint:8443/metadata/v1`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/opc/v1/instance/
  * Node Name: `http://lint:8443/opc/v1/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/opc/v2/instance/
  * Node Name: `http://lint:8443/opc/v2/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/openstack/latest/meta_data.json
  * Node Name: `http://lint:8443/openstack/latest/meta_data.json`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/reload
  * Node Name: `http://lint:8443/v1/admin/policy/reload`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://lint:8443/v1/admin/policy/reload/
  * Node Name: `http://lint:8443/v1/admin/policy/reload/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/lint
  * Node Name: `http://lint:8443/v1/lint ()({artifact:{type,form,encoding,data},phase,profileId,signerCertSha256,requestApproval})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `400`
  * Other Info: ``
* URL: http://lint:8443/v1/lint
  * Node Name: `http://lint:8443/v1/lint ()({artifact:{type,form,encoding,data},phase,profileId,signerCertSha256,requestApproval})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://lint:8443/v1/lint
  * Node Name: `http://lint:8443/v1/lint ()({artifact:{type,form,encoding,data},phase,profileId,signerCertSha256,requestApproval})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: http://lint:8443/v1/lint/
  * Node Name: `http://lint:8443/v1/lint/ ()({artifact:{type,form,encoding,data},phase,profileId,signerCertSha256,requestApproval})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``


Instances: 44

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4


