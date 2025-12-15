function Get-CertInfo {
    function Get-IISCerts {
        Import-Module WebAdministration
        
        # Get all HTTPS bindings
        $bindings = Get-WebBinding | Where-Object { $_.protocol -eq "https" }
        
        # Iterate through each binding to extract certificate details and site name
        $certificatesInUse = @()
        
        foreach ($binding in $bindings) {
            $bindingInfo = $binding.bindingInformation
            
            # Normalize binding information by removing everything up until and including the second colon
            $normalizedBindingInfo = $bindingInfo -replace '^[^:]*:[^:]*:', ''
        
            # Extract the site name by matching the normalized binding information
            $site = Get-WebSite | Where-Object { $_.bindings.collection.bindingInformation -contains $bindingInfo -or  $_.bindings.bindingInformation -like "*$normalizedBindingInfo*" }
            
            if ($site -ne $null) {
                $siteName = $site.name
        
                # Extract the certificate thumbprint from the binding
                $certHash = $binding.CertificateHash -as [string]
        
                if ($certHash) {
                    try {
                        $cert = Get-Item "Cert:\LocalMachine\My\$certHash" -ErrorAction Stop
                        $certificatesInUse += [PSCustomObject]@{
                            SiteName   = $siteName
                            Binding    = $bindingInfo
                            Thumbprint = $cert.Thumbprint
                            Subject    = $cert.Subject
                        }
                    } catch {
                        Write-Warning "Certificate with thumbprint $certHash not found in the certificate store."
                    }
                } else {
                    Write-Warning "No valid certificate thumbprint found in binding information: $bindingInfo."
                }
            } else {
                Write-Warning "No site found for binding information: $bindingInfo."
            }
        }
        
        $certificatesInUse | Format-Table -AutoSize
        }
        
        
        
    #Look for any java keystores on the server. (.jks files)
        
    function Get-JavaKeyStores {
        function Search-JksFiles {
            param (
                [string]$Path
            )
            
            # Use Get-ChildItem to find .jks files in the specified path
            Get-ChildItem -Path $Path -Recurse -Filter "*.jks" -ErrorAction SilentlyContinue |
                Select-Object @{Name="Java Key Stores"; Expression={$_.FullName}}
        }
        
        # Get all drive letters
        $drives = Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Root
        
        # Initialize an array to hold the job objects
        $jobs = @()
        
        # Start a job for each drive
        foreach ($drive in $drives) {
        
            $jobs += Search-JksFiles -Path $drive
        }
        $jobs
    }
        
    #NETSH Checker
    function Get-NetshData {
        $tempFile = [System.IO.Path]::GetTempFileName()
        $patterns = @("Hostname:port", "Certificate Hash", "Application ID")
        netsh http show sslcert | Select-String -Pattern $patterns > $tempFile

        $netshOutput = Get-Content -Path $tempFile

        # Process the output to add line breaks
        $processedOutput = $netshOutput -replace "Certificate Hash", "`nCertificate Hash"


        $processedOutput
        Remove-Item -Path $tempFile
            }

    # NGINX CHECKER


    function Get-NginxCerts {
        Start-Sleep 10
        $fileName = "nginx.conf"
        $searchTerms = @("ssl_certificate")
        
        # Get all available drives
        $drives = Get-PSDrive -PSProvider FileSystem
        
        # Initialize a flag to track if the file is found
        $fileFound = $false
        
        foreach ($drive in $drives) {
            Write-Host "Searching in drive: $($drive.Root)"
            
            # Get the full path of the file if it exists
            $filePath = Get-ChildItem -Path $drive.Root -Filter $fileName -Recurse -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
        
            if ($filePath) {
                Write-Host "`nNginx File found: $filePath"
                $fileFound = $true
                
                # Read the file and search for the terms
                $fileContent = Get-Content -Path $filePath
        
                foreach ($term in $searchTerms) {
                    $matchingLines = $fileContent | Select-String -Pattern $term | Where-Object { -not ($_.Line -match '^\s*#') -and -not ($_.Line -match 'ssl_certificate_key') }
                    
                    if ($matchingLines) {
                        #Write-Host "`nLines containing '$term':"
                        $matchingLines | ForEach-Object { 
                            Write-Host $_.Line 
                            $certPath = $_.Line -replace '.*\s', '' -replace ';$', ''
                            if (Test-Path -Path $certPath) {
                                $certDetails = Get-PfxCertificate -FilePath $certPath
                                [PSCustomObject]@{
                                    CertificateSubject = $certDetails.Subject
                                    CertificateThumbprint = $certDetails.Thumbprint
                                } | Format-List
                            } else {
                                Write-Host "Certificate file not found: $certPath"
                            }
                        }
                    } else {
                        Write-Host "`nNo lines containing '$term' found."
                    }
                }
            }
        }
        
        if (-not $fileFound) {
            Write-Host "File '$fileName' not found on any drive."
        }
    }


    #APACHE CHECKER

    function Get-ApacheCerts {
        $fileName = "httpd-ssl.conf"
        $searchTerms = @("SSLCertificateFile")
        
        # Get all available drives
        $drives = Get-PSDrive -PSProvider FileSystem
        
        # Initialize a flag to track if the file is found
        $fileFound = $false
        
        foreach ($drive in $drives) {
            Write-Host "Searching in drive: $($drive.Root)"
            
            # Get the full path of the file if it exists
            $filePath = Get-ChildItem -Path $drive.Root -Filter $fileName -Recurse -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
        
            if ($filePath) {
                Write-Host "`nApache File found: $filePath"
                $fileFound = $true
                
                # Read the file and search for the terms
                $fileContent = Get-Content -Path $filePath
        
                foreach ($term in $searchTerms) {
                    $matchingLines = $fileContent | Select-String -Pattern $term
                    
                    if ($matchingLines) {
                        #Write-Host "`nLines containing '$term':"
                        $matchingLines | ForEach-Object { 
                            Write-Host $_.Line 
                            $certPath = $_.Line -replace '.*\s', '' -replace ';$', '' -replace '^"|"$', ''
                            if (Test-Path -Path $certPath) {
                                $certDetails = Get-PfxCertificate -FilePath $certPath
                                [PSCustomObject]@{
                                    CertificateSubject = $certDetails.Subject
                                    CertificateThumbprint = $certDetails.Thumbprint
                                } | Format-List
                            } else {
                                Write-Host "Certificate file not found: $certPath"
                            }
                        }
                    } else {
                        Write-Host "`nNo lines containing '$term' found."
                    }
                }
            }
        }
        
        if (-not $fileFound) {
            Write-Host "File '$fileName' not found on any drive."
        }
    }
    Write-Output "####### Listing IIS Certs #######"
    Get-IISCerts
    Start-Sleep -Seconds 3
    Write-Output "####### Listing Netsh Data #######"
    Get-NetshData
    Start-Sleep -Seconds 3
    Write-Output "####### Listing Nginx Certs #######"
    Get-NginxCerts
    Start-Sleep -Seconds 20
    Write-Output "####### Listing Apache Certs #######"
    Get-ApacheCerts
    Start-Sleep -Seconds 20
    Write-Output "####### Listing Java Key Stores #######"
    Get-JavaKeyStores
}