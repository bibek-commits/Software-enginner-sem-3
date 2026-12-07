<?php
if(isset($_POST['login']))
{
$email=trim($_POST['email'] ?? '');
$password=$_POST['password'] ?? '';
$sql ="SELECT EmailId,Password,FullName FROM tblusers WHERE EmailId=:email";
$query= $dbh -> prepare($sql);
$query-> bindParam(':email', $email, PDO::PARAM_STR);
$query-> execute();
$user=$query->fetch(PDO::FETCH_OBJ);
$legacyPassword=$user && hash_equals($user->Password, md5($password));
if($user && (password_verify($password, $user->Password) || $legacyPassword))
{
if($legacyPassword)
{
$newPassword=password_hash($password, PASSWORD_DEFAULT);
$update=$dbh->prepare("UPDATE tblusers SET Password=:password WHERE EmailId=:email");
$update->bindParam(':password', $newPassword, PDO::PARAM_STR);
$update->bindParam(':email', $email, PDO::PARAM_STR);
$update->execute();
}
session_regenerate_id(true);
$_SESSION['login']=$user->EmailId;
$_SESSION['fname']=$user->FullName;
echo "<script>window.location.replace(window.location.pathname);</script>";
} else{
if(isset($_POST['login_page']))
{
echo "<script>window.location.replace('auth.php?mode=login&error=invalid');</script>";
}
else
{
echo "<script>alert('Invalid email or password');</script>";
}
}

}

?>

<?php // Customer authentication is handled on the shared auth.php page. ?>