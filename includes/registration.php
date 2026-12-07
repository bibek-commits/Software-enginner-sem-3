<?php
//error_reporting(0);
if(isset($_POST['signup']))
{
 $fname=trim($_POST['fullname'] ?? '');
 $email=trim($_POST['emailid'] ?? '');
 $mobile=trim($_POST['mobileno'] ?? '');
 $countryCode=$_POST['country_code'] ?? '';
 $password=$_POST['password'] ?? '';

 if(in_array($countryCode, array('+977', '+91', '+1', '+44', '+61', '+81', '+86'), true))
 {
   $mobile=$countryCode . $mobile;
 }

 if($fname === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $mobile === '' || $password === '')
 {
   echo "<script>alert('Please complete all registration fields with valid information.');</script>";
 }
 else
 {
 $check=$dbh->prepare("SELECT 1 FROM tblusers WHERE EmailId=:email");
 $check->bindParam(':email', $email, PDO::PARAM_STR);
 $check->execute();
 if($check->fetchColumn())
 {
   echo "<script>alert('This email is already registered. Please log in.');</script>";
 }
 else
 {
 $password=password_hash($password, PASSWORD_DEFAULT);
$sql="INSERT INTO  tblusers(FullName,EmailId,ContactNo,Password) VALUES(:fname,:email,:mobile,:password)";
$query = $dbh->prepare($sql);
$query->bindParam(':fname',$fname,PDO::PARAM_STR);
$query->bindParam(':email',$email,PDO::PARAM_STR);
$query->bindParam(':mobile',$mobile,PDO::PARAM_STR);
$query->bindParam(':password',$password,PDO::PARAM_STR);
$query->execute();
$lastInsertId = $dbh->lastInsertId();
if($lastInsertId)
{
echo "<script>alert('Registration successful. Please log in.'); window.location.href='auth.php?mode=login&registered=1';</script>";
}
else 
{
echo "<script>alert('Something went wrong. Please try again');</script>";
}
 }
 }
}

?>


<?php // Customer registration is handled on the shared auth.php page. ?>